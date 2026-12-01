// The private-balance engine: the shielded-ledger client driven step by step, with real progress,
// planned fees and phone-friendly work placement.
//
// Where the work happens:
//   - proofs: a dedicated worker (prover.worker.ts); the calling thread only builds witnesses
//   - finding claimable payments: a pool of scan workers sized to the device (claim-scan.ts)
//   - everything that leaves the device: transfers from one-time identities (wallet.ts), address
//     lookups and log reads anonymously, only "make private" and "move out" under the user's own
//     principal (the ICP ledger sees those regardless)
// Secrets (note keys, the vetKey) live in memory while the engine is open; the device keeps only what the
// client already encrypts with a vetKey-derived key (note cache, this device's activity list).
import type { Identity } from '@icp-sdk/core/agent';
import type { Principal } from '@icp-sdk/core/principal';
import { encPkHex, vetkeyShieldedAccountFor, type ShieldedAccount } from './account.js';
import { createScanPool, type ScanPool } from './claim-scan.js';
import {
	claimsByReference,
	findClaims,
	formatNoteReference,
	formatReference,
	groupPayments,
	loadClaimsCache,
	parsePaymentReference,
	pendingFromMemos,
	rebuildClaims,
	recipientPrincipal,
	sendClaimable,
	sweepOneTime,
	syncClaims,
	type FoundClaim,
	type PaymentGroup
} from './claims.js';
import { configureZk } from './config.js';
import { decoyFor, envelopeContext } from './envelope.js';
import {
	actorsFor,
	anonymousActorsAt,
	anonymousLedger,
	anonymousTokenBalance,
	type Actors,
	type TokenActor
} from './ic.js';
import { defaultKeysetStore, type KeysetStore } from './keyset-cache.js';
import { loadKeyset } from './keyset.js';
import { createLogMirror, type LogMirror } from './log-mirror.js';
import { planAction, planMakePrivate, TOP_UP_E8S, type Kind, type Plan } from './plan.js';
import type { ProverModule } from './prover-module.js';
import {
	checkReceipt,
	claimedNoteRcm,
	ownNoteRcm,
	payerClaimableParts,
	receiptForClaimed,
	receiptForPaid,
	receiptForReceived,
	sweepPosition,
	type Receipt
} from './receipt-core.js';
import type {
	Fees,
	FindPaymentResult,
	IncomingPayment,
	OnProgress,
	PendingSent,
	Progress,
	Quote,
	ReceivedPayment,
	SendResult,
	StepId
} from './types.js';
import {
	indexedDbStore,
	lookupPrincipal,
	orderIdBytes,
	orderIdFrom,
	peekCache,
	privateTransfer,
	registerInDirectory,
	shield,
	syncWallet,
	tokenBalance,
	unshield,
	type CacheStore,
	type OrderId,
	type OwnedNote,
	type ReceivedRecord
} from './wallet.js';
import initProver, * as proverMain from './wasm/prover/pool_prover_wasm.js';
import type {
	ClaimScanWorker,
	ProverRequest,
	ProverResponse,
	ProverWorker
} from './worker-protocol.js';

/// The network the engine talks to. `mainnet()` (mainnet.ts) gives the live one.
export interface ZkNetwork {
	host: string;
	zkLedger: string;
	token: string;
	directory: string;
	vetkdMasterKey: string;
	/// Where the proving keys are served: a path on the app's origin or an absolute URL.
	keysBase: string;
	/// Refuse to prove against a ledger whose verifying keys are not frozen (mainnet: true).
	requireFrozenKeys: boolean;
}

export interface Snapshot {
	privateE8s: bigint;
	publicE8s: bigint;
	noteCount: number;
	incoming: IncomingPayment[];
	pendingSent: PendingSent[];
	/// Every payment this account has received, newest first: direct payments and claimable ones.
	received: ReceivedPayment[];
	registered: boolean;
}

/// Where a wasm module comes from: a URL to fetch (e.g. Vite's `?url` import of the package's
/// `wasm/prover.wasm`), a compiled module, its bytes, or a function that loads one of those (Node
/// reads the files from disk this way).
export type WasmLocation =
	| string
	| URL
	| WebAssembly.Module
	| BufferSource
	| (() => Promise<string | URL | WebAssembly.Module | BufferSource>);

export interface PrivateEngineInit {
	network: ZkNetwork;
	/// The signed-in user's identity (the wallet's own; the engine never sees a key it can export).
	identity: Identity;
	/// The two workers: with Vite, `import ProverWorker from 'menese-shielded-icp/workers/prover?worker'`.
	workers: { prover: () => ProverWorker; claimScan: () => ClaimScanWorker };
	/// The two wasm modules; default: their location next to the package's own glue code.
	wasm?: { prover?: WasmLocation; claimScan?: WasmLocation };
	/// The encrypted note cache; default: IndexedDB when there is one, else none.
	store?: CacheStore | null;
	/// Where the proving keys are cached; default: IndexedDB when there is one, else none.
	keysetStore?: KeysetStore | null;
	/// How the proving keys are fetched from `keysBase`; default: the global fetch.
	fetchKeys?: typeof fetch;
	/// Claim scan workers; default: from the device's cores and memory.
	scanWorkers?: number;
}

export interface SendArgs {
	/// The recipient's principal, as text.
	to: string;
	amountE8s: bigint;
	onProgress: OnProgress;
	/// The shop's order id: a string of at most 32 bytes in UTF-8, or at most 32 bytes. Sealed inside
	/// the payment for the recipient alone and bound to its commitment.
	orderId?: OrderId;
}

type Listener = (payment: ReceivedPayment) => void | Promise<void>;

// Progress weights per stage (sum 1 over an action). Proofs dominate on phones.
const WEIGHT: Record<StepId, number> = {
	keys: 0.25,
	prepare: 0.2,
	approve: 0.08,
	prove: 0.32,
	submit: 0.1,
	confirm: 0.05
};

class Progressor {
	private done = 0;
	private readonly total: number;
	constructor(
		private readonly steps: StepId[],
		private readonly on: OnProgress
	) {
		this.total = steps.reduce((t, s) => t + WEIGHT[s], 0);
	}
	at(step: StepId, within = 0, bytes?: Progress['bytes']): void {
		const before = this.steps.slice(0, this.steps.indexOf(step)).reduce((t, s) => t + WEIGHT[s], 0);
		this.done = Math.max(this.done, before + WEIGHT[step] * Math.min(1, within));
		this.on({ step, fraction: Math.min(0.99, this.done / this.total), bytes });
	}
}

/// A fetch that reports bytes as they arrive, for the one-time key download.
const progressFetch = (
	onBytes: (done: number, total: number) => void,
	expectedTotal: number,
	base: typeof fetch = fetch
): typeof fetch => {
	let done = 0;
	return async (input: RequestInfo | URL, init?: RequestInit) => {
		const response = await base(input, init);
		if (!response.ok || response.body === null) {
			return response;
		}
		const reader = response.body.getReader();
		const chunks: Uint8Array[] = [];
		for (;;) {
			const { done: end, value } = await reader.read();
			if (end) {
				break;
			}
			chunks.push(value);
			done += value.length;
			// a retried part counts its bytes twice; the bar stops at full rather than running past it
			onBytes(Math.min(done, expectedTotal), expectedTotal);
		}
		return new Response(new Blob(chunks as BlobPart[]), {
			status: response.status,
			headers: response.headers
		});
	};
};

const KEYSET_BYTES = 8_903_520;

const DEFAULT_PROVER_WASM = (): URL =>
	new URL('./wasm/prover/pool_prover_wasm_bg.wasm', import.meta.url);
const DEFAULT_SCAN_WASM = (): URL =>
	new URL('./wasm/claim-scan/claim_scan_wasm_bg.wasm', import.meta.url);

/// The wasm at `location`, compiled once. A URL is fetched; bytes are compiled; a module is used as is.
export const compileWasm = async (where: WasmLocation): Promise<WebAssembly.Module> => {
	const location = typeof where === 'function' ? await where() : where;
	if (location instanceof WebAssembly.Module) {
		return location;
	}
	if (typeof location === 'string' || location instanceof URL) {
		const response = await fetch(location);
		if (!response.ok) {
			throw new Error(`wasm ${String(location)} returned HTTP ${response.status}`);
		}
		return await WebAssembly.compile(await response.arrayBuffer());
	}
	return await WebAssembly.compile(location);
};

/// The public ICP balance of `principal`, read with no identity and no open engine: one query, so a
/// screen can show it while the engine is still opening (or before it is ever opened).
export const publicBalanceOf = async ({
	network,
	principal
}: {
	network: ZkNetwork;
	principal: Principal;
}): Promise<bigint> => {
	configureZk(network);
	return BigInt(await anonymousTokenBalance(principal));
};

interface Settled {
	status: 'paid' | 'takenBack';
	sweep: { position: number; rcm: string; v: bigint } | null;
}

export class PrivateEngine {
	private actors: Actors | null = null;
	private account: ShieldedAccount | null = null;
	private wasm: ProverModule | null = null; // the prover module with prove_* routed to the worker
	private proverModule: WebAssembly.Module | null = null;
	private keys: { transfer: Uint8Array; deposit: Uint8Array } | null = null;
	private keysLoading: Promise<void> | null = null;
	private worker: ProverWorker | null = null;
	private readonly pending = new Map<
		number,
		{ resolve: (v: string) => void; reject: (e: Error) => void }
	>();
	private nextId = 0;
	private onProved: (() => void) | null = null;
	private onApproved: (() => void) | null = null;
	/// the note log, kept on the device (log-mirror.ts): the spent set, the leaves and the blocks
	private log: LogMirror | null = null;
	private receivedNotes: ReceivedRecord[] = [];
	/// claimable payments to this account whose parts are spent: who spent them (by reference)
	private readonly settled = new Map<string, Settled>();
	private readonly listeners = new Set<Listener>();
	/// references already passed to onPayment listeners
	private readonly reported = new Set<string>();
	private notes: OwnedNote[] = [];
	private claimsFound: FoundClaim[] = [];
	private claimsCursor = 0;
	/// set once claimsCursor/claimsFound hold this session's place (from the device's record or a scan)
	private claimsKnown = false;
	private scanPool: ScanPool | null = null;
	private scanPoolReady: Promise<ScanPool> | null = null;
	/// set once a sync has completed: the note set and balances below come from the ledger
	private synced = false;
	private readonly net: ZkNetwork;
	private readonly identity: Identity;
	private readonly init: PrivateEngineInit;
	fees: Fees = { sendE8s: 10_000_000n, moveOutBps: 30, ledgerE8s: 10_000n };
	snapshot: Snapshot = {
		privateE8s: 0n,
		publicE8s: 0n,
		noteCount: 0,
		incoming: [],
		pendingSent: [],
		received: [],
		registered: false
	};

	constructor(init: PrivateEngineInit) {
		this.init = init;
		this.net = init.network;
		this.identity = init.identity;
	}

	get keysCached(): boolean {
		return this.keys !== null;
	}

	/// The first note position the device's copy of the note log holds for proofs: 0 when it holds the
	/// whole log (or before the first sync), else the pool's tree checkpoint it starts at.
	get logStart(): number {
		return this.log?.origin ?? 0;
	}

	private get open_(): { actors: Actors; account: ShieldedAccount; wasm: ProverModule } {
		if (this.actors === null || this.account === null || this.wasm === null) {
			throw new Error('The private balance is not open yet.');
		}
		return { actors: this.actors, account: this.account, wasm: this.wasm };
	}

	private get spendKeys(): { transfer: Uint8Array; deposit: Uint8Array } {
		if (this.keys === null) {
			throw new Error('The proving keys are not loaded yet.');
		}
		return this.keys;
	}

	// ─── open and close ───────────────────────────────────────────────────────────────────────────

	/// Turn on private balance for this account: file its private address in the directory. Until then
	/// nobody can send to it directly; payments to it arrive as claimable payments.
	async enable(): Promise<void> {
		await this.register();
	}

	async open(): Promise<void> {
		configureZk(this.net);
		this.proverModule = await compileWasm(this.init.wasm?.prover ?? DEFAULT_PROVER_WASM());
		await initProver({ module_or_path: this.proverModule });
		const worker = this.init.workers.prover();
		this.worker = worker;
		const started = new Promise<void>((resolve, reject) => {
			worker.onmessage = (event: { data: ProverResponse }) => {
				const m = event.data;
				if (m.type === 'ready') {
					resolve();
					return;
				}
				if (m.type === 'keys-ready') {
					return;
				}
				if (m.type === 'error' && m.id === undefined) {
					// before start-up this fails open(); after it, a failure the worker could not tie to a
					// request (a refused key load) fails every proof that is waiting, never leaves it hanging
					const failure = new Error(m.error);
					reject(failure);
					this.failPending(failure);
					return;
				}
				const job = m.id === undefined ? undefined : this.pending.get(m.id);
				if (job === undefined || m.id === undefined) {
					return;
				}
				this.pending.delete(m.id);
				if (m.type === 'error') {
					job.reject(new Error(m.error));
				} else if (m.type === 'result') {
					this.onProved?.();
					job.resolve(m.out);
				}
			};
			// a worker that dies fails open() if it has not started, and every proof waiting on it after
			worker.onerror = (e: { error?: unknown; message: string }) => {
				const failure = e.error instanceof Error ? e.error : new Error(e.message);
				reject(failure);
				this.failPending(new Error(`The prover stopped: ${failure.message}`));
			};
		});
		worker.postMessage({ type: 'init', wasm: this.proverModule });
		await started;
		const prove = (request: Omit<Extract<ProverRequest, { id: number }>, 'id'>): Promise<string> =>
			new Promise<string>((resolve, reject) => {
				const id = this.nextId++;
				this.pending.set(id, { resolve, reject });
				worker.postMessage({ ...request, id });
			});
		this.wasm = {
			...proverMain,
			// the keyset bytes are already in the worker; the argument stays for the client's call shape
			prove_deposit: (_pk, value, pk, rho, rcm) =>
				prove({ type: 'prove_deposit', args: [value, pk, rho, rcm] }),
			prove_transfer: (_pk, witness) => prove({ type: 'prove_transfer', args: [witness] })
		};
		const actors = await actorsFor(this.identity);
		// report the moment the ledger allowance is in place (make private: prove → approve → submit)
		const { token } = actors;
		actors.token = new Proxy(token, {
			get: (target, prop, receiver) =>
				prop === 'icrc2_approve'
					? async (...args: Parameters<TokenActor['icrc2_approve']>) => {
							const r = await target.icrc2_approve(...args);
							this.onApproved?.();
							return r;
						}
					: Reflect.get(target, prop, receiver)
		});
		this.actors = actors;
		this.account = await vetkeyShieldedAccountFor(this.wasm, actors);
		const prover = this.wasm;
		this.log = createLogMirror({
			account: this.account,
			store: this.store,
			// how a pool checkpoint is checked before the copy starts at it: the root it gives with the
			// leaves after it must be the one the chain records
			rootFrom: ({ start, leaves }) =>
				prover.tree_root_from(
					JSON.stringify({ filled: start.filled, next_index: start.next_index }),
					JSON.stringify(leaves)
				)
		});
		actors.log = this.log;
		const entry = await lookupPrincipal(actors.principal.toText());
		this.snapshot.registered =
			entry !== null &&
			entry.shielded_pk === this.account.pk &&
			entry.enc_pk === encPkHex(this.account.encPk);
		if (entry !== null && !this.snapshot.registered) {
			throw new Error('This account already has a different private address. Nothing was changed.');
		}
		const anon = await anonymousLedger();
		const [sendFee, protocol] = await Promise.all([
			anon.required_transfer_fee(0n),
			anon.protocol_fee_status()
		]);
		this.fees = {
			sendE8s: BigInt(sendFee),
			moveOutBps: Number(protocol.unshield_bps),
			ledgerE8s: BigInt(protocol.transparent_ledger_fee)
		};
	}

	close(): void {
		this.worker?.terminate();
		this.scanPool?.close();
		this.failPending(new Error('closed'));
	}

	/// Reject every proof waiting on the prover worker.
	private failPending(failure: Error): void {
		for (const job of this.pending.values()) {
			job.reject(failure);
		}
		this.pending.clear();
	}

	/// Spent nullifiers, built locally from the public log (no per-note queries, which would tell the
	/// node providers which notes this account owns). The log is append-only: only the tail is read each time.
	/// The spent set of the whole log, from the device's copy and what the ledger added since.
	private async spentSet(): Promise<Set<string>> {
		const log = this.mirror;
		await log.sync();
		return log.spent;
	}

	private get mirror(): LogMirror {
		if (this.log === null) {
			throw new Error('The private balance is not open yet.');
		}
		return this.log;
	}

	/// The encrypted cache's storage: the one given, else IndexedDB when there is one, else none.
	private get store(): CacheStore | null {
		return this.init.store !== undefined
			? this.init.store
			: globalThis.indexedDB === undefined
				? null
				: indexedDbStore();
	}

	moveOutFee(amount: bigint): bigint {
		return this.fees.ledgerE8s + (amount * BigInt(this.fees.moveOutBps) + 9_999n) / 10_000n;
	}

	/// The private balance this device saw at its last sync, read with no network call, or null when
	/// none is saved (an account that keeps no cache, a new device, another pool). Only for showing
	/// while the first sync runs: nothing is planned or spent from it, and `snapshot` stays as it is
	/// until a sync lands.
	async lastSeen(): Promise<bigint | null> {
		if (this.account === null) {
			return null;
		}
		const saved = await peekCache(this.account, this.store).catch(() => null);
		return saved === null ? null : saved.notes.reduce((t, n) => t + n.v, 0n);
	}

	/// Notes, public balance, claimable payments to this account, and this account's own unclaimed sends.
	/// Syncs run one after another: one asked for while another runs starts when it ends, from where
	/// it left the scans, so two together never both scan the whole log (an app's load and an action's
	/// confirmation on a new device). Each still reads the ledger as it is when that sync starts.
	sync({ onScan }: { onScan?: (done: number, total: number) => void } = {}): Promise<Snapshot> {
		const next = this.syncing.catch(() => undefined).then(() => this.syncOnce({ onScan }));
		this.syncing = next;
		return next;
	}

	private syncing: Promise<unknown> = Promise.resolve();

	private async syncOnce({
		onScan
	}: {
		onScan?: (done: number, total: number) => void;
	}): Promise<Snapshot> {
		const { actors, account, wasm } = this.open_;
		const { store } = this;
		// The payment search reads the claim log and tries the vetKey on it while the notes are read;
		// only its last step (checking what it found against the note log) waits for the notes. It
		// starts where the last one stopped: this session's place, else the device's sealed record of
		// an earlier session (claims.ts loadClaimsCache), else the first envelope.
		const claimSearch = (async () => {
			const start = (this.claimsKnown
				? { cursor: this.claimsCursor, claims: this.claimsFound }
				: await loadClaimsCache({ account, store }).catch(() => null)) ?? {
				cursor: 0,
				claims: []
			};
			const found = await findClaims(account.vetKey, {
				from: start.cursor,
				scanner: await this.scanner(account),
				onProgress: onScan ?? null
			});
			return { start, found };
		})();
		// awaited below; a failed note read must not leave it unhandled
		claimSearch.catch(() => undefined);
		const [scan, publicE8s] = await Promise.all([
			// The note search reads its records from the device's copy of the log, brought to hold the
			// account's birthday on (where the note search reads from: every note the account owns is at
			// or after it, and so is every spend of one). Filing the birthday does not hold it back.
			syncWallet({ ...actors, log: this.mirror }, wasm, account, {
				store,
				publishInBackground: true
			}),
			tokenBalance(actors, actors.principal)
		]);
		this.notes = scan.notes;
		this.receivedNotes = scan.received;
		await this.mirror.cover(scan.birthday);
		const spent = await this.spentSet();
		const { start, found } = await claimSearch;
		// Earlier finds stay known, their spent flags refreshed against the current spent set, and the
		// place reached is kept on the device (claims.ts syncClaims).
		const claims = await syncClaims({
			account,
			store,
			known: start,
			spent,
			nullifierOf: (c) => wasm.note_nullifier_hex(c.nk, c.note.rho),
			scan: async () => ({
				claims: await rebuildClaims(wasm, found.opened, { spent, log: this.mirror }),
				cursor: found.cursor
			})
		});
		// A payment below the copy's start (sent before the account's birthday) needs every block from
		// it on, for its spent flag and its proof. The copy is lowered to the first page, not to the
		// payment's page: the scan read every envelope, and a read from that page would point at it.
		const nullifierOf = (c: FoundClaim): string => wasm.note_nullifier_hex(c.nk, c.note.rho);
		if ([...claims.claims, ...this.claimsFound].some((c) => c.position < this.mirror.origin)) {
			await this.mirror.cover(0);
			claims.claims = claims.claims.map((c) => ({ ...c, spent: spent.has(nullifierOf(c)) }));
		}
		this.claimsKnown = true;
		this.claimsCursor = claims.cursor;
		// merged, not replaced: a payment findPayment added while this scan ran stays known
		const byNote = new Map(claims.claims.map((c) => [c.note.cm, c]));
		for (const c of this.claimsFound) {
			if (!byNote.has(c.note.cm)) {
				byNote.set(c.note.cm, { ...c, spent: spent.has(nullifierOf(c)) });
			}
		}
		this.claimsFound = [...byNote.values()];
		const groups = groupPayments(this.claimsFound);
		const incoming = this.incomingOf(groups);
		const received = await this.receivedList(groups);
		const pending = await pendingFromMemos(wasm, this.notes, spent, account.nk, this.mirror);
		const pendingSent: PendingSent[] = pending
			.filter((p) => p.complete)
			.map((p) => ({ id: p.otkNk, to: p.to, amountE8s: p.total - this.fees.sendE8s }));
		this.snapshot = {
			...this.snapshot,
			privateE8s: this.notes.reduce((t, n) => t + n.v, 0n),
			publicE8s: BigInt(publicE8s),
			noteCount: this.notes.length,
			incoming,
			pendingSent,
			received
		};
		this.synced = true;
		await this.report(received);
		return this.snapshot;
	}

	/// The claim scan's workers, made once, even when two syncs start together; a failed start is tried
	/// again by the next sync.
	private scanner(account: ShieldedAccount): Promise<ScanPool> {
		this.scanPoolReady ??= (async (): Promise<ScanPool> => {
			const scanWasm = await compileWasm(this.init.wasm?.claimScan ?? DEFAULT_SCAN_WASM());
			const nav = globalThis.navigator as (Navigator & { deviceMemory?: number }) | undefined;
			const memory = nav?.deviceMemory;
			// a device that reports 0 cores (or none) is treated as 4, as before
			const reported = nav?.hardwareConcurrency;
			const cores = reported === undefined || reported === 0 ? 4 : reported;
			// leave a core for the page; low-memory phones get two workers
			const workers =
				this.init.scanWorkers ??
				(memory !== undefined && memory < 3 ? 2 : Math.max(1, Math.min(cores - 1, 6)));
			this.scanPool = await createScanPool({
				vetKey: account.vetKey,
				wasm: scanWasm,
				makeWorker: this.init.workers.claimScan,
				workers
			});
			return this.scanPool;
		})().catch((e: unknown) => {
			this.scanPoolReady = null; // a failed start is tried again by the next sync
			throw e;
		});
		return this.scanPoolReady;
	}

	/// Claimable payments to this account, ready to claim: every part found and unspent, worth more
	/// than the claim's fee. The amount is what lands after that fee.
	private incomingOf(groups: PaymentGroup[]): IncomingPayment[] {
		return groups
			.filter((p) => p.complete && p.total > this.fees.sendE8s)
			.map((p) => ({
				id: p.otkNk,
				amountE8s: p.total - this.fees.sendE8s,
				reference: p.reference ?? '',
				receivedAt: Math.min(...p.notes.map((n) => Number(n.time) / 1e6))
			}));
	}

	/// Find a claimable payment to this account by its reference, without the claim scan: only the
	/// envelopes the reference names are opened (claims.ts claimsByReference, which reads their
	/// 100-envelope page, and the note log from the payment's page on). A payment found is added to
	/// snapshot.incoming and can be claimed at once; the scan finds it again later as the same payment.
	async findPayment({ reference }: { reference: string }): Promise<FindPaymentResult> {
		const parsed = parsePaymentReference(reference);
		if (parsed === null) {
			return { error: 'reference-invalid' };
		}
		if (parsed.kind === 'direct') {
			// a direct payment is already in the recipient's private balance: nothing to claim
			return { error: 'reference-direct' };
		}
		const { account, wasm } = this.open_;
		const log = this.mirror;
		const found = await claimsByReference(wasm, account.vetKey, reference, { log });
		if ('error' in found) {
			return { error: found.error };
		}
		// found.claims carry spent flags from a range that holds every spend of their notes; earlier
		// finds keep a spent flag once set (a note is never unspent) and gain any the set now shows
		const byNote = new Map<string, FoundClaim>();
		for (const c of this.claimsFound) {
			byNote.set(c.note.cm, {
				...c,
				spent: c.spent || log.spent.has(wasm.note_nullifier_hex(c.nk, c.note.rho))
			});
		}
		for (const c of found.claims) {
			byNote.set(c.note.cm, c);
		}
		this.claimsFound = [...byNote.values()];
		const cms = new Set(found.claims.map((c) => c.note.cm));
		const group = groupPayments(this.claimsFound).find((g) =>
			g.notes.some((n) => cms.has(n.note.cm))
		);
		if (group === undefined) {
			return { error: 'reference-not-found' };
		}
		if (group.notes.every((n) => n.spent)) {
			return { error: 'payment-settled' };
		}
		if (!group.complete) {
			return { error: 'payment-incomplete' };
		}
		const [payment] = this.incomingOf([group]);
		if (payment === undefined) {
			return { error: 'payment-below-fee' };
		}
		this.snapshot = {
			...this.snapshot,
			incoming: [...this.snapshot.incoming.filter((p) => p.id !== payment.id), payment]
		};
		return { payment };
	}

	// ─── payments received (a shop's inbox) ─────────────────────────────────────────────────────

	/// Direct payments (found by the note scan) and claimable ones (found by the claim scan), with
	/// what happened to each claimable one: still waiting, claimed by this account, or taken back.
	private async receivedList(groups: PaymentGroup[]): Promise<ReceivedPayment[]> {
		const { actors, account, wasm } = this.open_;
		const out: ReceivedPayment[] = this.receivedNotes.map((r) => ({
			reference: formatNoteReference(r.position),
			amountE8s: r.v,
			orderId: orderIdFrom(r.pay),
			receivedAt: r.time ?? 0,
			status: 'paid',
			kind: 'direct',
			claimId: null
		}));
		for (const g of groups) {
			// a part still missing from the claim log scan has no reference yet
			if (g.reference !== null) {
				let status: ReceivedPayment['status'] = 'claimable';
				let listed = true;
				if (g.notes.every((n) => n.spent)) {
					let known = this.settled.get(g.reference);
					if (known === undefined) {
						const at = sweepPosition(g.notes, this.mirror.spentAt);
						const own = at === null ? null : await ownNoteRcm(actors, wasm, account, at);
						known =
							own !== null && at !== null
								? { status: 'paid', sweep: { position: at, rcm: own.rcm, v: own.v } }
								: { status: 'takenBack', sweep: null };
						this.settled.set(g.reference, known);
					}
					({ status } = known);
				} else if (!g.complete) {
					listed = false;
				}
				if (listed) {
					const sweep = this.settled.get(g.reference)?.sweep ?? null;
					out.push({
						reference: g.reference,
						amountE8s: sweep === null ? g.total - this.fees.sendE8s : sweep.v,
						orderId: orderIdFrom(g.pay),
						receivedAt: Math.floor(Math.min(...g.notes.map((n) => Number(n.time) / 1e6))),
						status,
						kind: 'claimable',
						claimId: status === 'claimable' ? g.otkNk : null
					});
				}
			}
		}
		return out.sort((a, b) => b.receivedAt - a.receivedAt);
	}

	/// Call `listener` once for every payment that is in this account's private balance: a direct
	/// payment when it is first seen, a claimable one once it is claimed. Each sync() reports the
	/// payments it finds; a new engine (a restarted shop server) reports earlier payments again on
	/// its first sync, so a listener must be safe to call twice for one payment (mark an order paid,
	/// not "add to the total"). Returns a function that removes the listener.
	onPayment(listener: Listener): () => void {
		this.listeners.add(listener);
		return () => {
			this.listeners.delete(listener);
		};
	}

	private async report(received: ReceivedPayment[]): Promise<void> {
		const fresh = received
			.filter((p) => p.status === 'paid' && !this.reported.has(p.reference))
			.sort((a, b) => a.receivedAt - b.receivedAt);
		// all of them are marked before any listener runs: a sync that overlaps this one (an action's
		// own sync while a listener is still busy) must not report them a second time
		for (const p of fresh) {
			this.reported.add(p.reference);
		}
		for (const p of fresh) {
			for (const listener of [...this.listeners]) {
				try {
					await listener(p);
				} catch (e: unknown) {
					// a listener's own failure must not stop the inbox; it is reported, not swallowed
					console.error('onPayment listener failed for', p.reference, e);
				}
			}
		}
	}

	// ─── receipts ───────────────────────────────────────────────────────────────────────────────

	/// A receipt for one payment this account made or received: its opening, which anyone can check
	/// with verifyReceipt (receipt.ts) without keys. It shows that payment only (amount, recipient,
	/// order id, where it is on the log), never a balance, another payment or a key. A claimable
	/// payment has a receipt once it has been claimed.
	async receipt({ reference }: { reference: string }): Promise<Receipt> {
		const { actors, account, wasm } = this.open_;
		const ref = parsePaymentReference(reference);
		if (ref === null) {
			throw new Error('That is not a payment reference (or a digit is wrong).');
		}
		const ledgerId = this.net.zkLedger;
		const me = actors.principal.toText();
		await this.spentSet();
		let receipt: Receipt;
		if (ref.kind === 'direct') {
			const rec = this.receivedNotes.find((r) => r.position === ref.position);
			receipt =
				rec === undefined
					? await receiptForPaid(ledgerId, actors, wasm, account, ref.position)
					: receiptForReceived(ledgerId, me, rec);
		} else {
			const text = formatReference(ref.indices);
			const group = groupPayments(this.claimsFound).find((g) => g.reference === text);
			if (group === undefined) {
				const sent = await payerClaimableParts(actors, wasm, account, ref.indices);
				const at = sweepPosition(sent.parts, this.mirror.spentAt);
				if (at === null) {
					throw new Error(
						'This payment has not been claimed yet, so there is nothing to show: until it is claimed you can still take it back.'
					);
				}
				const total = sent.parts.reduce((t, p) => t + p.v, 0n);
				receipt = receiptForClaimed(
					ledgerId,
					text,
					sent.to,
					sent.otk,
					sent.parts,
					{ position: at, rcm: claimedNoteRcm(wasm, sent.otk) },
					total - this.fees.sendE8s
				);
			} else {
				const known = this.settled.get(text);
				if (known === undefined || known.status !== 'paid' || known.sweep === null) {
					throw new Error(
						'This payment has not been claimed yet. Claim it first; a receipt can be made once it is in your private balance.'
					);
				}
				receipt = receiptForClaimed(
					ledgerId,
					text,
					me,
					group.otkNk,
					group.notes,
					{ position: known.sweep.position, rcm: known.sweep.rcm },
					known.sweep.v
				);
			}
		}
		// never hand out a receipt that does not check
		const check = await checkReceipt(receipt, {
			actors: await anonymousActorsAt(this.net),
			wasm,
			ledgerId
		});
		if (!check.valid) {
			throw new Error(
				ref.kind === 'claimable'
					? `A receipt for this payment cannot be made here (${check.reason}). If the recipient claimed it with an earlier version of the app, ask them for the receipt.`
					: `A receipt for this payment cannot be made (${check.reason}).`
			);
		}
		return receipt;
	}

	// ─── keys ───────────────────────────────────────────────────────────────────────────────────

	/// Download (first time) or load from this device, verify against the ledger's certified anchor,
	/// and hand the proving keys to the prover worker.
	ensureKeys(onBytes?: (done: number, total: number) => void): Promise<void> {
		if (this.keys !== null) {
			return Promise.resolve();
		}
		this.keysLoading ??= (async (): Promise<void> => {
			const { wasm } = this.open_;
			const anchor = await (await anonymousLedger()).verifying_key_anchor();
			if (this.net.requireFrozenKeys && !anchor.frozen) {
				throw new Error("The ledger's proof keys are not locked yet, so the app will not use it.");
			}
			const keyset = await loadKeyset(anchor, {
				base: this.net.keysBase,
				store: this.init.keysetStore !== undefined ? this.init.keysetStore : defaultKeysetStore(),
				fetchImpl:
					onBytes === undefined
						? this.init.fetchKeys
						: progressFetch(onBytes, KEYSET_BYTES, this.init.fetchKeys)
			});
			if (
				!wasm.assert_pk_matches_vk(keyset.transfer, keyset.transferVk) ||
				!wasm.assert_pk_matches_vk(keyset.deposit, keyset.depositVk)
			) {
				throw new Error("The proving keys do not belong to this ledger's verifying keys.");
			}
			const transfer = keyset.transfer.slice();
			const deposit = keyset.deposit.slice();
			this.worker?.postMessage(
				{ type: 'keys', transfer: transfer.buffer, deposit: deposit.buffer },
				[transfer.buffer, deposit.buffer]
			);
			this.keys = { transfer: keyset.transfer, deposit: keyset.deposit };
		})().catch((e: unknown) => {
			this.keysLoading = null;
			throw e;
		});
		return this.keysLoading;
	}

	// ─── planning ───────────────────────────────────────────────────────────────────────────────

	private plan(kind: Kind, amount: bigint): Plan {
		return planAction({
			kind,
			amountE8s: amount,
			notes: this.notes.map((n) => n.v),
			publicE8s: this.snapshot.publicE8s,
			sendFeeE8s: this.fees.sendE8s,
			ledgerFeeE8s: this.fees.ledgerE8s,
			moveOutFee: (a) => this.moveOutFee(a)
		});
	}

	private planMakePrivate(amount: bigint): Plan {
		return planMakePrivate({
			amountE8s: amount,
			noteCount: this.notes.length,
			publicE8s: this.snapshot.publicE8s,
			ledgerFeeE8s: this.fees.ledgerE8s
		});
	}

	private stepsFor(plan: Pick<Plan, 'steps'>, main: StepId[]): StepId[] {
		const prep = plan.steps.some((s) => s.kind === 'topUp' || s.kind === 'merge');
		return [
			...(this.keys === null ? (['keys'] as StepId[]) : []),
			...(prep ? (['prepare'] as StepId[]) : []),
			...main
		];
	}

	/// What `kind` of `amountE8s` will cost and take, before anything is sent. For a send, `to` decides
	/// whether it goes straight into a private balance or as a claimable payment.
	async quote({
		kind,
		amountE8s,
		to
	}: {
		kind: 'makePrivate' | 'send' | 'moveOut';
		amountE8s: bigint;
		to?: string;
	}): Promise<Quote> {
		if (kind === 'makePrivate') {
			const plan = this.planMakePrivate(amountE8s);
			return {
				possible: plan.possible,
				reason: plan.reason,
				privateFeesE8s: plan.privateFeesE8s,
				publicFeesE8s: plan.publicFeesE8s,
				claimable: false,
				steps: [
					...(this.keys === null ? (['keys'] as StepId[]) : []),
					'prove',
					'approve',
					'submit',
					'confirm'
				]
			};
		}
		let k: Kind = kind;
		let claimable = false;
		if (kind === 'send') {
			if (to === undefined || to === '') {
				return {
					possible: false,
					reason: 'Enter who to pay.',
					privateFeesE8s: 0n,
					publicFeesE8s: 0n,
					claimable: false,
					steps: []
				};
			}
			claimable = (await lookupPrincipal(to)) === null;
			if (claimable) {
				k = 'claimable';
			}
		}
		const plan = this.plan(k, amountE8s);
		return {
			possible: plan.possible,
			reason: plan.reason,
			privateFeesE8s: plan.privateFeesE8s,
			publicFeesE8s: plan.publicFeesE8s,
			claimable,
			steps: this.stepsFor(plan, ['prove', 'submit', 'confirm'])
		};
	}

	// ─── actions ────────────────────────────────────────────────────────────────────────────────

	private async withProgress<T>(
		steps: StepId[],
		onProgress: OnProgress,
		run: (p: Progressor) => Promise<T>
	): Promise<T> {
		const p = new Progressor(steps, onProgress);
		if (steps[0] === 'keys') {
			p.at('keys', 0, { done: 0, total: KEYSET_BYTES });
			await this.ensureKeys((done, total) => p.at('keys', done / total, { done, total }));
		} else {
			await this.ensureKeys();
		}
		try {
			return await run(p);
		} finally {
			this.onProved = null;
			this.onApproved = null;
		}
	}

	private async register(): Promise<void> {
		if (this.snapshot.registered) {
			return;
		}
		const { actors, account } = this.open_;
		const res = await registerInDirectory(actors, account, encPkHex(account.encPk));
		if ('err' in res) {
			throw new Error(`Could not set up your private balance: ${res.err}`);
		}
		this.snapshot.registered = true;
	}

	private accept(res: { outcome: string }, what: string): void {
		if (!String(res.outcome).startsWith('ACCEPT')) {
			throw new Error(`The ledger refused ${what} (${res.outcome}). Nothing was moved.`);
		}
	}

	/// Run the plan's preparation steps (top-ups, merges) against the live note set.
	private async prepare(plan: Plan, p: Progressor): Promise<void> {
		const prep = plan.steps.filter((s) => s.kind === 'topUp' || s.kind === 'merge');
		let i = 0;
		for (const step of prep) {
			const { actors, account, wasm } = this.open_;
			p.at('prepare', i / prep.length);
			if (step.kind === 'topUp') {
				const { res } = await shield(actors, wasm, this.spendKeys, account, TOP_UP_E8S);
				this.accept(res, 'preparing your private balance');
			} else {
				const [a, b] = [...this.notes].sort((x, y) => (x.v > y.v ? -1 : 1));
				const self = { shielded_pk: account.pk, enc_pk: encPkHex(account.encPk) };
				const { res } = await privateTransfer(
					actors,
					wasm,
					this.spendKeys,
					account,
					[a, b],
					self,
					a.v + b.v - this.fees.sendE8s,
					this.fees.sendE8s
				);
				this.accept(res, 'combining your notes');
			}
			await this.sync();
			i++;
		}
	}

	private largestPair(): [OwnedNote, OwnedNote] {
		const sorted = [...this.notes].sort((x, y) => (x.v > y.v ? -1 : 1));
		return [sorted[0], sorted[1]];
	}

	/// Move `amountE8s` of the account's ICP into its private balance.
	async makePrivate({
		amountE8s,
		onProgress
	}: {
		amountE8s: bigint;
		onProgress: OnProgress;
	}): Promise<void> {
		const amount = amountE8s;
		// refused before anything moves: a first deposit that ran out of ICP after the main note would
		// leave the balance in one note, which cannot move until another arrives
		// against the notes the account holds (a first deposit adds a second note) and the ICP balance now
		if (!this.synced) {
			await this.sync();
		}
		const { actors: payer } = this.open_;
		this.snapshot.publicE8s = BigInt(await tokenBalance(payer, payer.principal));
		const plan = this.planMakePrivate(amount);
		if (!plan.possible) {
			throw new Error(plan.reason ?? 'Not possible');
		}
		// a balance held in one note cannot move: the first time, add a second (1 e8s) note as well
		const second = this.notes.length === 0;
		const steps: StepId[] = [
			...(this.keys === null ? (['keys'] as StepId[]) : []),
			'prove',
			'approve',
			'submit',
			'confirm'
		];
		await this.withProgress(steps, onProgress, async (p) => {
			await this.register();
			const { actors, account, wasm } = this.open_;
			for (const value of second ? [amount, TOP_UP_E8S] : [amount]) {
				p.at('prove', value === amount ? 0 : 0.5);
				this.onProved = () => p.at('approve');
				this.onApproved = () => p.at('submit');
				const { res } = await shield(actors, wasm, this.spendKeys, account, value);
				this.accept(res, 'making ICP private');
				p.at('submit', value === amount ? 0.5 : 1);
			}
			p.at('confirm');
			await this.sync();
		});
	}

	/// Pay `to` (a principal, as text). The result's `reference` identifies the payment for both sides
	/// (snapshot.received, receipt) and is safe to share: it opens nothing.
	async sendPrivately({
		to: recipient,
		amountE8s: amount,
		onProgress,
		orderId
	}: SendArgs): Promise<SendResult> {
		orderIdBytes(orderId); // refuse a bad order id before anything moves
		const entry = await lookupPrincipal(recipient);
		const plan = this.plan(entry === null ? 'claimable' : 'send', amount);
		if (!plan.possible) {
			throw new Error(plan.reason ?? 'Not possible');
		}
		return this.withProgress(
			this.stepsFor(plan, ['prove', 'submit', 'confirm']),
			onProgress,
			async (p) => {
				await this.prepare(plan, p);
				const { actors, account, wasm } = this.open_;
				p.at('prove');
				this.onProved = () => p.at('submit');
				if (entry !== null) {
					const { res, tx } = await privateTransfer(
						actors,
						wasm,
						this.spendKeys,
						account,
						this.largestPair(),
						entry,
						amount,
						this.fees.sendE8s,
						{ payment: { to: recipient, orderId } }
					);
					this.accept(res, 'the payment');
					p.at('confirm');
					await this.sync();
					// a transfer appends its two outputs in one message: the payment note is output 1, and the
					// ledger's reply counts both; the position is checked against the log, not assumed
					const position = Number(res.note_count) - 2;
					await this.mirror.sync();
					if (this.mirror.leafAt(position) !== tx.cm_out1_hex) {
						throw new Error(
							"The payment went through, but the ledger's log does not show it where expected. Sync and look for it in your history."
						);
					}
					return { claimable: false, reference: formatNoteReference(position) };
				}
				// claimable: part 1 = amount + the recipient's claim fee; part 2 = 0, spending part 1's change
				const { dpk, pool } = await envelopeContext(actors);
				const f = this.fees.sendE8s;
				const pair1 = this.largestPair();
				const sent = await sendClaimable(actors, wasm, this.spendKeys, account, {
					dpk,
					poolPrincipal: pool,
					recipient: recipientPrincipal(recipient),
					parts: [amount + f, 0n],
					spends: [
						pair1,
						async () => {
							await this.sync();
							const used = new Set(pair1.map((n) => n.cm));
							const rest = this.notes
								.filter((n) => !used.has(n.cm))
								.sort((x, y) => (x.v > y.v ? -1 : 1));
							if (rest.length < 2) {
								throw new Error(
									'The first part went through, but the second part has no notes to spend. Try again from Private.'
								);
							}
							return [rest[0], rest[1]];
						}
					],
					fee: f,
					orderId: orderId ?? null
				});
				for (const r of sent.results) {
					this.accept(r, 'the payment');
				}
				if (sent.results.length !== 2) {
					throw new Error('The payment did not complete. Nothing more was sent.');
				}
				p.at('confirm');
				await this.sync();
				if (sent.reference === null) {
					throw new Error(
						'The payment went through, but its reference could not be read back from the claim log. Sync and find it in your pending payments.'
					);
				}
				return { claimable: true, reference: sent.reference };
			}
		);
	}

	/// Claim a claimable payment found by sync (snapshot.incoming[].id).
	async claim({
		paymentId,
		onProgress
	}: {
		paymentId: string;
		onProgress: OnProgress;
	}): Promise<void> {
		const payment = groupPayments(this.claimsFound).find((g) => g.otkNk === paymentId);
		if (payment === undefined || !payment.complete) {
			throw new Error('That payment is not available to claim.');
		}
		await this.withProgress(
			this.stepsFor({ steps: [] }, ['prove', 'submit', 'confirm']),
			onProgress,
			async (p) => {
				await this.register();
				const { actors, account, wasm } = this.open_;
				p.at('prove');
				this.onProved = () => p.at('submit');
				const { dpk, pool } = await envelopeContext(actors);
				const decoy = await decoyFor(dpk, pool);
				const { res } = await sweepOneTime(actors, wasm, this.spendKeys, account, payment.notes, {
					fee: this.fees.sendE8s,
					...decoy
				});
				this.accept(res, 'the claim');
				p.at('confirm');
				await this.sync();
			}
		);
	}

	/// Take back a claimable payment this account sent that is not claimed yet (snapshot.pendingSent[].id).
	async takeBack({
		paymentId,
		onProgress
	}: {
		paymentId: string;
		onProgress: OnProgress;
	}): Promise<void> {
		const { account, wasm } = this.open_;
		const spent = await this.spentSet();
		const pending = (await pendingFromMemos(wasm, this.notes, spent, account.nk, this.mirror)).find(
			(g) => g.otkNk === paymentId
		);
		if (pending === undefined || !pending.complete) {
			throw new Error('That payment has already been claimed or taken back.');
		}
		await this.withProgress(
			this.stepsFor({ steps: [] }, ['prove', 'submit', 'confirm']),
			onProgress,
			async (p) => {
				const { actors } = this.open_;
				p.at('prove');
				this.onProved = () => p.at('submit');
				const { dpk, pool } = await envelopeContext(actors);
				const decoy = await decoyFor(dpk, pool);
				const { res } = await sweepOneTime(actors, wasm, this.spendKeys, account, pending.notes, {
					fee: this.fees.sendE8s,
					...decoy
				});
				this.accept(res, 'taking the payment back');
				p.at('confirm');
				await this.sync();
			}
		);
	}

	/// Move `amountE8s` out of the private balance back to the account's ICP.
	async moveOut({
		amountE8s,
		onProgress
	}: {
		amountE8s: bigint;
		onProgress: OnProgress;
	}): Promise<void> {
		const plan = this.plan('moveOut', amountE8s);
		if (!plan.possible) {
			throw new Error(plan.reason ?? 'Not possible');
		}
		await this.withProgress(
			this.stepsFor(plan, ['prove', 'submit', 'confirm']),
			onProgress,
			async (p) => {
				await this.prepare(plan, p);
				const { actors, account, wasm } = this.open_;
				p.at('prove');
				this.onProved = () => p.at('submit');
				const res = await unshield(
					actors,
					wasm,
					this.spendKeys,
					account,
					this.largestPair(),
					amountE8s
				);
				// an unshield is accepted, then paid out by the ledger's token leg in the same call
				if (!String(res.outcome).startsWith('ACCEPT')) {
					throw new Error(`The ledger refused moving out (${res.outcome}). Nothing was moved.`);
				}
				p.at('confirm');
				await this.sync();
			}
		);
	}
}
