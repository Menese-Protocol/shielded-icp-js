// Claimable private payments, client half.
//
// A payment to an ICP principal that has never used the shielded ledger. The value is locked to a
// ONE-TIME key derived from the sender's own key; the one-time key and each note's opening travel
// to the recipient's principal in a vetKeys IBE ciphertext (the "envelope"), which the ledger binds
// to the proof and logs. The recipient's normal sign-in vetKey decrypts it. The sender can take an
// unclaimed payment back at any time; whoever spends the one-time notes first wins.
//
// The transfer statement spends exactly two notes, so a claimable payment is two transfers, each
// creating one note for the same one-time key, and is claimed (or cancelled) in one transfer.
import { IbeCiphertext, type DerivedPublicKey, type VetKey } from '@dfinity/vetkeys';
import { Principal } from '@icp-sdk/core/principal';
import nacl from 'tweetnacl';
import type { ShieldedAccount } from './account.js';
import { BLOCKS_PER_PAGE, CANISTERS, HOST } from './config.js';
import type { ClaimRecord } from './declarations/zk_ledger_h.types.js';
import { CLAIM_PAYLOAD_LEN, claimBinding, concat, sealClaim } from './envelope.js';
import { blob, bytesToHex, hexToBytes } from './hex.js';
import { anonymousLedger, type DirectoryActor } from './ic.js';
import type { LogMirror } from './log-mirror.js';
import type { PoolActor } from './pool-interface.js';
import type { ProverModule } from './prover-module.js';
import {
	boundOrderId,
	newPayment,
	openCacheRecord,
	openEnvelope,
	orderIdBytes,
	privateTransferEx,
	readNotes,
	sealCacheRecord,
	ZERO_FIELD,
	type CacheStore,
	type ClaimMemo,
	type LogRecord,
	type OrderId,
	type OwnedNote,
	type PayFields,
	type ProvedTransfer,
	type SpendKeys
} from './wallet.js';

export {
	CLAIM_ENVELOPE_LEN,
	CLAIM_PAYLOAD_LEN,
	claimBinding,
	decoyEnvelope,
	decoyFor,
	sealClaim
} from './envelope.js';
const PAYLOAD_VERSION = 1;
const enc = new TextEncoder();

type Wasm = Pick<
	ProverModule,
	| 'field_from_seed'
	| 'shielded_address'
	| 'note_commitment_hex'
	| 'note_nullifier_hex'
	| 'random_field'
>;
type MutationResult = Awaited<ReturnType<PoolActor['shield']>>;

/// The one-time key for a claimable payment: deterministic in the sender's spend key and the first
/// input nullifier of the payment's FIRST transfer, so the sender can always recompute it.
/// SHA-512 output (64 B) is reduced into the scalar field by the prover's field_from_seed.
export const oneTimeKey = (
	wasm: Pick<ProverModule, 'field_from_seed' | 'shielded_address'>,
	senderNkHex: string,
	firstNfHex: string
): { nk: string; pk: string } => {
	const seed = nacl.hash(
		concat(enc.encode('picp-claim-otk/v1'), hexToBytes(senderNkHex), hexToBytes(firstNfHex))
	);
	const nk = wasm.field_from_seed(seed);
	return { nk, pk: wasm.shielded_address(nk) };
};

/// The commitment randomness of one claimable note written by earlier client versions,
/// deterministic in the sender's key and that transfer's first input nullifier.
export const claimRcm = (
	wasm: Pick<ProverModule, 'field_from_seed'>,
	senderNkHex: string,
	nfHex: string
): string =>
	wasm.field_from_seed(
		nacl.hash(concat(enc.encode('picp-claim-rcm/v1'), hexToBytes(senderNkHex), hexToBytes(nfHex)))
	);

/// The payment seed of one claimable note (wallet.ts newPayment): deterministic in the sender's key
/// and that transfer's first input nullifier, so the sender can always recompute it. Revealing it
/// in a receipt reveals nothing about the sender's key (it is a hash output).
export const claimPaySeed = (senderNkHex: string, nfHex: string): string =>
	bytesToHex(
		nacl
			.hash(
				concat(enc.encode('picp-claim-pay-seed/v1'), hexToBytes(senderNkHex), hexToBytes(nfHex))
			)
			.slice(0, 32)
	);

/// The X25519 key a claimable note's own ciphertext is sealed to, derived from the payment's
/// one-time key. Whoever can open the envelope (the recipient) or wrote it (the sender) knows the
/// one-time key, and so can read the note's sealed payment fields (the order id); nobody else can.
/// Earlier client versions sealed this ciphertext to a throwaway key; it is the same length either way.
export const claimNoteBox = (otkNkHex: string): nacl.BoxKeyPair =>
	nacl.box.keyPair.fromSecretKey(
		nacl.hash(concat(enc.encode('picp-claim-note-box/v1'), hexToBytes(otkNkHex))).slice(0, 32)
	);

/// The commitment randomness of the note a claim (or a take-back) creates for the full amount:
/// deterministic in the payment's one-time key, so the sender of a claimed payment can also show
/// where it landed (receipt-core.ts). Each one-time key is spent exactly once.
export const sweepRcm = (wasm: Pick<ProverModule, 'field_from_seed'>, otkNkHex: string): string =>
	wasm.field_from_seed(
		nacl.hash(concat(enc.encode('picp-claim-sweep-rcm/v1'), hexToBytes(otkNkHex)))
	);

export interface ClaimPayload {
	part: number;
	parts: number;
	v: bigint;
	rcm: string;
	otkNk: string;
}

export const encodePayload = ({ part, parts, v, rcm, otkNk }: ClaimPayload): Uint8Array => {
	const b = new Uint8Array(CLAIM_PAYLOAD_LEN);
	b[0] = PAYLOAD_VERSION;
	b[1] = part;
	b[2] = parts;
	new DataView(b.buffer).setBigUint64(8, BigInt(v), true);
	b.set(hexToBytes(rcm), 16);
	b.set(hexToBytes(otkNk), 48);
	return b;
};

export const decodePayload = (b: Uint8Array): ClaimPayload | null => {
	if (b.length !== CLAIM_PAYLOAD_LEN || b[0] !== PAYLOAD_VERSION) {
		return null;
	}
	if (b[2] < 1 || b[1] >= b[2]) {
		return null;
	}
	// the five reserved bytes are zero (the same rule as claim-scan-wasm plausible_payload)
	if (b.subarray(3, 8).some((x) => x !== 0)) {
		return null;
	}
	return {
		part: b[1],
		parts: b[2],
		v: new DataView(b.buffer, b.byteOffset).getBigUint64(8, true),
		rcm: bytesToHex(b.slice(16, 48)),
		otkNk: bytesToHex(b.slice(48, 80))
	};
};

/// Open an envelope with the caller's vetKey; null if it is not addressed to them.
export const openClaim = (vetKey: VetKey, envelope: Uint8Array): ClaimPayload | null => {
	try {
		return decodePayload(IbeCiphertext.deserialize(envelope).decrypt(vetKey));
	} catch {
		return null;
	}
};

// ---- payment references ----
// A claimable payment's reference is the claim-log index of its first envelope, the offsets of its
// other parts, and a Damm check digit (catches every single-digit error and every adjacent
// transposition): "48213-2-6". It is not a secret: it opens nothing without the recipient's vetKey,
// and it shows no amount. With it the recipient reads one page of envelopes instead of searching.

const DAMM = [
	[0, 3, 1, 7, 5, 9, 8, 6, 4, 2],
	[7, 0, 9, 2, 1, 5, 4, 8, 6, 3],
	[4, 2, 0, 6, 8, 7, 1, 3, 5, 9],
	[1, 7, 5, 0, 9, 8, 3, 4, 2, 6],
	[6, 1, 2, 3, 0, 4, 5, 9, 7, 8],
	[3, 6, 7, 4, 2, 0, 9, 5, 8, 1],
	[5, 8, 6, 9, 7, 2, 0, 1, 3, 4],
	[8, 9, 4, 5, 3, 6, 2, 0, 1, 7],
	[9, 4, 3, 8, 6, 1, 7, 2, 0, 5],
	[2, 5, 8, 1, 4, 3, 6, 7, 9, 0]
];
const damm = (digits: string): number => [...digits].reduce((i, d) => DAMM[i][Number(d)], 0);
// Each number is length-prefixed so different splits of the same digits check differently.
const checkDigits = (numbers: number[]): string =>
	numbers.map((n) => `${String(n).length}${n}`).join('');

/// "48213-2-6" for a first envelope at index 48213 and a second part 2 envelopes later.
/// (The reference of a claimable payment.)
export const formatReference = (indices: number[]): string => {
	const [first, ...rest] = indices;
	const numbers = [first, ...rest.map((i) => i - first)];
	if (numbers.some((n, k) => !Number.isSafeInteger(n) || n < 0 || (k > 0 && n === 0))) {
		throw new Error('bad reference indices');
	}
	return [...numbers, damm(checkDigits(numbers))].join('-');
};

// A number in a reference is written without leading zeros. A typed 0 in front of a number would
// change its length, which the length-prefixed check string would see as more than one changed
// digit, so it is refused outright rather than left to the check digit.
const REF_NUMBER = /^(0|[1-9]\d{0,14})$/;

/// The claim-log indices in a reference, or null when it is malformed or its check digit fails.
export const parseReference = (text: string): number[] | null => {
	const fields = String(text)
		.trim()
		.replace(/^PAY\s*/i, '')
		.split(/[-\s]+/)
		.filter(Boolean);
	if (fields.length < 2 || !fields.every((f) => REF_NUMBER.test(f))) {
		return null;
	}
	const numbers = fields.slice(0, -1).map(Number);
	if (
		numbers.slice(1).some((n) => n === 0) ||
		damm(checkDigits(numbers)) !== Number(fields[fields.length - 1])
	) {
		return null;
	}
	return [numbers[0], ...numbers.slice(1).map((d) => numbers[0] + d)];
};

/// The reference of a payment straight into a private balance: the log position of the transfer
/// that made it, the output slot (0, the payment note) and the check digit, "48213-0-7". A
/// claimable reference never has a 0 after its first number, so the two kinds cannot be confused.
/// Like a claimable reference it is not a secret: the public log already shows that a transfer
/// sits at that position, and the reference opens nothing.
export const formatNoteReference = (position: number): string => {
	if (!Number.isSafeInteger(position) || position < 0) {
		throw new Error('bad note position');
	}
	const numbers = [position, 0];
	return [...numbers, damm(checkDigits(numbers))].join('-');
};

export type PaymentReference =
	{ kind: 'direct'; position: number } | { kind: 'claimable'; indices: number[] };

/// Any payment reference: { kind: "direct", position } or { kind: "claimable", indices }, or null
/// when it is malformed or its check digit fails.
export const parsePaymentReference = (text: string): PaymentReference | null => {
	const fields = String(text)
		.trim()
		.replace(/^PAY\s*/i, '')
		.split(/[-\s]+/)
		.filter(Boolean);
	if (fields.length === 3 && fields.every((f) => REF_NUMBER.test(f)) && fields[1] === '0') {
		const numbers = [Number(fields[0]), 0];
		if (damm(checkDigits(numbers)) !== Number(fields[2])) {
			return null;
		}
		return { kind: 'direct', position: numbers[0] };
	}
	const indices = parseReference(text);
	return indices ? { kind: 'claimable', indices } : null;
};

const sameBytes = (a: Uint8Array, b: Uint8Array): boolean =>
	a.length === b.length && a.every((x, i) => x === b[i]);

const CLAIM_PAGE = 100;

/// The sender's side: find its own envelopes in the claim log (read anonymously, from `fromIndex`)
/// by their bytes, and format the reference.
const referenceFor = async (
	anon: PoolActor,
	envelopes: Uint8Array[],
	fromIndex: number
): Promise<string | null> => {
	const indices: (number | null)[] = new Array<number | null>(envelopes.length).fill(null);
	const total = Number((await anon.claim_status()).total);
	for (let start = fromIndex; start < total && indices.includes(null); start += CLAIM_PAGE) {
		const page = await anon.claim_envelopes(BigInt(start), BigInt(CLAIM_PAGE));
		for (const r of page.records) {
			const k = envelopes.findIndex(
				(e, j) => indices[j] === null && sameBytes(e, blob(r.envelope))
			);
			if (k >= 0) {
				indices[k] = Number(r.index);
			}
		}
		if (page.records.length === 0) {
			break;
		}
	}
	return indices.includes(null) ? null : formatReference(indices as number[]);
};

type SpendPair = [OwnedNote, OwnedNote];

/// Send `parts.length` transfers that together pay sum(parts) to `recipient` (a Principal) as a
/// claimable payment. `spends` is one pair of the sender's own notes per transfer. Each transfer's
/// first output is a one-time-key note with a real envelope; its second output is the sender's
/// change, sealed to the sender, carrying a memo (the one-time key + this part) so the sender's
/// client can show and cancel the pending payment from its own history. Returns the payment
/// reference to give the recipient once every part is accepted. A later part's pair may be given as
/// a function, called once the part before it is accepted: it can then spend that part's change.
export const sendClaimable = async (
	actors: { ledger: PoolActor; directory: DirectoryActor },
	wasm: Wasm & Pick<ProverModule, 'prove_transfer'>,
	keys: SpendKeys,
	account: Pick<ShieldedAccount, 'nk' | 'pk' | 'encPk'>,
	{
		dpk,
		poolPrincipal,
		recipient,
		parts,
		spends,
		fee,
		orderId = null
	}: {
		dpk: DerivedPublicKey;
		poolPrincipal: Principal;
		recipient: Principal;
		parts: bigint[];
		spends: (SpendPair | (() => Promise<SpendPair>))[];
		fee: bigint;
		orderId?: OrderId | null;
	}
): Promise<{
	otk: { nk: string; pk: string };
	results: MutationResult[];
	senders: Principal[];
	reference: string | null;
}> => {
	if (parts.length !== spends.length || parts.length < 1 || parts.length > 255) {
		throw new Error('one spend pair per part');
	}
	const [first] = spends;
	if (typeof first === 'function') {
		throw new Error("the first part's notes are given directly");
	}
	const anon = await anonymousLedger();
	const fromIndex = Number((await anon.claim_status()).total);
	const firstNf = wasm.note_nullifier_hex(account.nk, first[0].rho);
	const otk = oneTimeKey(wasm, account.nk, firstNf);
	const order = orderIdBytes(orderId);
	const box = claimNoteBox(otk.nk);
	const results: MutationResult[] = [];
	const senders: Principal[] = []; // the one-time identity each part was submitted from
	const envelopes: Uint8Array[] = [];
	const priorValues: string[] = []; // the values of the parts already accepted, carried in later parts' memos
	for (let k = 0; k < parts.length; k++) {
		const spend = spends[k];
		const [a, b] = typeof spend === 'function' ? await spend() : spend;
		const nf1 = wasm.note_nullifier_hex(account.nk, a.rho);
		// the order id rides in the claim note's own ciphertext (sealed to the one-time key's box key)
		// and is bound to its commitment through rcm, exactly as in a direct payment note
		const { pay, rcm } = newPayment(wasm, order, claimPaySeed(account.nk, nf1));
		const v = BigInt(parts[k]);
		const change = a.v + b.v - v - BigInt(fee);
		if (change < 0n) {
			throw new Error(`part ${k}: inputs ${a.v + b.v} do not cover ${v} + fee ${fee}`);
		}
		const envelope = sealClaim(
			dpk,
			recipient,
			encodePayload({ part: k, parts: parts.length, v, rcm, otkNk: otk.nk })
		);
		envelopes.push(envelope);
		const memo: ClaimMemo = {
			kind: 'claimable',
			to: recipient.toText(),
			otk_nk: otk.nk,
			part: k,
			parts: parts.length,
			v: v.toString(),
			rcm
		};
		// A later part may spend an earlier part's change note, and that change note carried the earlier
		// part's memo. So each later memo also names the earlier parts' values; with the sender's key
		// that is enough to find their claim notes again (pendingFromMemos). ~20 B, inside the note size.
		if (priorValues.length > 0) {
			memo.w = priorValues.slice();
		}
		const { res, sender } = await privateTransferEx(actors, wasm, keys, {
			inputs: [
				{ note: a, nk: account.nk },
				{ note: b, nk: account.nk }
			],
			outputs: [
				{ v, pk: otk.pk, rcm, sealTo: box.publicKey, pay },
				{ v: change, pk: account.pk, rcm: wasm.random_field(), sealTo: account.encPk, memo }
			],
			fee: BigInt(fee),
			envelope,
			bindingHex: await claimBinding(poolPrincipal, envelope)
		});
		results.push(res);
		senders.push(sender);
		if (res.outcome !== 'ACCEPT') {
			break;
		}
		priorValues.push(v.toString());
	}
	const complete = results.length === parts.length && results.every((r) => r.outcome === 'ACCEPT');
	return {
		otk,
		results,
		senders,
		reference: complete ? await referenceFor(anon, envelopes, fromIndex) : null
	};
};

/// The note log by position, read in ONE bulk read, anonymously. Reading a single position would
/// tell whoever answers the query which note the client cares about; reading the whole log tells
/// them nothing (and the claim that follows reads it in full anyway, for its Merkle path).
const notesByPosition = async (anon: PoolActor): Promise<Map<number, LogRecord>> =>
	new Map((await readNotes({ ledger: anon })).map((b) => [b.position, b]));

/// The log's block at a position.
type BlockAt = (position: number) => Promise<LogRecord | undefined>;

/// Blocks from the device's copy of the log (log-mirror.ts), brought to the tip first; a block it
/// cannot give, or every block when there is no copy, comes from one bulk read of the whole log.
/// Exported for its tests.
export const blockSource = async ({ log }: { log?: LogMirror | null }): Promise<BlockAt> => {
	let whole: Promise<Map<number, LogRecord>> | null = null;
	const fromNetwork: BlockAt = async (position) => {
		whole ??= anonymousLedger().then(notesByPosition);
		return (await whole).get(position);
	};
	if (log === undefined || log === null) {
		return fromNetwork;
	}
	await log.sync();
	return async (position) => {
		// below the copy's start, the copy is lowered to the first page: a read from the block's own
		// page would point at it
		if (position < log.origin) {
			await log.cover(0);
		}
		return (
			(position < log.cursor ? await log.blockAt(position).catch(() => undefined) : undefined) ??
			(await fromNetwork(position))
		);
	};
};

/// A claimable note found for this account (or rebuilt from the sender's own memo).
export interface FoundClaim extends ClaimPayload {
	position: number;
	index?: number;
	time?: bigint;
	note: { v: bigint; rho: string; rcm: string; cm: string };
	nk: string;
	nf?: string;
	spent: boolean;
	pay?: PayFields;
	to?: string;
}

/// Rebuild opened envelopes into spendable notes, each checked against the public log (`blocks`
/// is read only when an envelope opened).
const rebuild = async (
	blocksOf: () => Promise<BlockAt>,
	wasm: Wasm,
	opened: { p: ClaimPayload; r: ClaimRecord }[],
	spent: Set<string>
): Promise<FoundClaim[]> => {
	const found: FoundClaim[] = [];
	if (opened.length === 0) {
		return found;
	}
	const blockAt = await blocksOf();
	for (const { p, r } of opened) {
		const position = Number(r.note_position);
		const block = await blockAt(position);
		if (block !== undefined) {
			const [rho] = block.nullifiers; // output_1's rho is the transfer's first nullifier
			const pk = wasm.shielded_address(p.otkNk);
			const cm = wasm.note_commitment_hex(p.v, pk, rho, p.rcm);
			// an envelope that does not open the note it claims to: ignore
			if (cm === block.commitment) {
				const nf = wasm.note_nullifier_hex(p.otkNk, rho);
				// the claim note's sealed payment fields (written by this client version), checked against rcm
				const sealed = openEnvelope(claimNoteBox(p.otkNk).secretKey, hexToBytes(block.ciphertext));
				const pay =
					sealed !== null &&
					sealed.v === p.v &&
					sealed.rcm === p.rcm &&
					boundOrderId(wasm, sealed).bound
						? (sealed.pay ?? null)
						: null;
				found.push({
					...p,
					position,
					index: Number(r.index),
					time: r.time,
					note: { v: p.v, rho, rcm: p.rcm, cm },
					nk: p.otkNk,
					nf,
					spent: spent.has(nf),
					...(pay ? { pay } : {})
				});
			}
		}
	}
	return found;
};

/// What claimScan.ts createScanPool provides: native-speed envelope search across workers.
export interface EnvelopeScanner {
	scan(envelopes: Uint8Array[]): Promise<number[]>;
}

/// Search envelopes [from, total), NEWEST FIRST (a payment the recipient was just told about is
/// found first), for those addressed to this vetKey. All reads are anonymous. `onProgress(done,
/// total)` reports the search; `spent` is the locally-built nullifier set. `scanner` (claim-scan.ts
/// createScanPool, or anything with `scan(envelopes) -> Promise<indices>`) does the search at
/// native speed across the device's cores; without one it runs here in JavaScript. Either way
/// every match is decrypted in full by @dfinity/vetkeys before it is used.
export const scanClaims = async (
	wasm: Wasm,
	vetKey: VetKey,
	{
		from = 0,
		pageSize = 500,
		spent = new Set<string>(),
		onProgress = null,
		scanner = null,
		log = null
	}: {
		from?: number;
		pageSize?: number;
		spent?: Set<string>;
		/// the device's copy of the log, for the blocks behind what the scan finds
		log?: LogMirror | null;
		onProgress?: ((done: number, total: number) => void) | null;
		scanner?: EnvelopeScanner | null;
	} = {}
): Promise<{ claims: FoundClaim[]; cursor: number }> => {
	const found = await findClaims(vetKey, { from, pageSize, onProgress, scanner });
	return {
		claims: await rebuildClaims(wasm, found.opened, { spent, log }),
		cursor: found.cursor
	};
};

/// Envelopes that opened with this account's vetKey, with the record each was read from.
export interface OpenedClaim {
	p: ClaimPayload;
	r: ClaimRecord;
}

// Claim pages read at once.
export const CLAIM_READS_AT_ONCE = 8;

/// The search half of scanClaims: the envelopes [from, total) that open with this vetKey, newest
/// first, and the cursor it reached (total). It reads no note log, so it can run while the notes are
/// read. Pages of `pageSize` are read at fixed places (multiples of `pageSize`, from the page holding
/// `from`), so a read names no position of this account's; CLAIM_READS_AT_ONCE pages are read at
/// once, each searched as it arrives.
export const findClaims = async (
	vetKey: VetKey,
	{
		from = 0,
		pageSize = 500,
		onProgress = null,
		scanner = null
	}: {
		from?: number;
		pageSize?: number;
		onProgress?: ((done: number, total: number) => void) | null;
		scanner?: EnvelopeScanner | null;
	} = {}
): Promise<{ opened: OpenedClaim[]; cursor: number }> => {
	if (!Number.isSafeInteger(pageSize) || pageSize <= 0) {
		throw new Error('a claim page size is a positive integer');
	}
	const anon = await anonymousLedger();
	const total = Number((await anon.claim_status()).total);
	const starts: number[] = [];
	// nothing new: no page to read
	if (from < total) {
		for (let s = Math.floor(from / pageSize) * pageSize; s < total; s += pageSize) {
			starts.push(s);
		}
	}
	const perPage = new Array<OpenedClaim[]>(starts.length);
	let done = 0;
	const one = async (i: number): Promise<void> => {
		const s = starts[i];
		const page = await anon.claim_envelopes(BigInt(s), BigInt(Math.min(pageSize, total - s)));
		const records = page.records.filter((r) => Number(r.index) >= from).reverse();
		const tryAt =
			scanner === null
				? records.map((_, j) => j)
				: await scanner.scan(records.map((r) => blob(r.envelope)));
		const opened: OpenedClaim[] = [];
		for (const j of tryAt) {
			const r = records[j];
			const p = openClaim(vetKey, blob(r.envelope));
			if (p !== null) {
				opened.push({ p, r });
			}
		}
		perPage[i] = opened;
		done += records.length;
		if (onProgress !== null) {
			onProgress(done, total - from);
		}
	};
	let next = 0;
	await Promise.all(
		Array.from({ length: Math.min(CLAIM_READS_AT_ONCE, starts.length) }, async () => {
			while (next < starts.length) {
				await one(next++);
			}
		})
	);
	return { opened: perPage.reverse().flat(), cursor: total };
};

/// The rebuild half of scanClaims: envelopes found as spendable notes, each checked against the
/// public log (from the device's copy where it holds the block).
export const rebuildClaims = (
	wasm: Wasm,
	opened: OpenedClaim[],
	{ spent = new Set<string>(), log = null }: { spent?: Set<string>; log?: LogMirror | null } = {}
): Promise<FoundClaim[]> => rebuild(() => blockSource({ log }), wasm, opened, spent);

/// Where a reference lookup starts reading the note log: the start of the log page that holds the
/// earliest note of EVERY envelope on the envelope pages read (not only the ones that opened), so
/// the range read says nothing about which of them is the payment.
export const referenceLogFrom = (notePositions: number[]): number =>
	Math.floor(Math.min(...notePositions) / BLOCKS_PER_PAGE) * BLOCKS_PER_PAGE;

/// Find a payment by its reference: read the page(s) of 100 envelopes holding the referenced
/// indices (whoever answers learns only the pages) and open just those envelopes. Returns the
/// claims, or { error } when the reference is malformed or nothing there opens with this vetKey.
export const claimsByReference = async (
	wasm: Wasm,
	vetKey: VetKey,
	reference: string,
	{ spent = new Set<string>(), log = null }: { spent?: Set<string>; log?: LogMirror | null } = {}
): Promise<{ claims: FoundClaim[] } | { error: 'reference-invalid' | 'reference-not-found' }> => {
	const indices = parseReference(reference);
	if (indices === null) {
		return { error: 'reference-invalid' };
	}
	const anon = await anonymousLedger();
	const pages = [...new Set(indices.map((i) => Math.floor(i / CLAIM_PAGE) * CLAIM_PAGE))];
	const records = new Map<number, ClaimRecord>();
	for (const start of pages) {
		const page = await anon.claim_envelopes(BigInt(start), BigInt(CLAIM_PAGE));
		for (const r of page.records) {
			records.set(Number(r.index), r);
		}
	}
	const opened: { p: ClaimPayload; r: ClaimRecord }[] = [];
	for (const i of indices) {
		const r = records.get(i);
		const p = r === undefined ? null : openClaim(vetKey, blob(r.envelope));
		if (p !== null && r !== undefined) {
			opened.push({ p, r });
		}
	}
	if (opened.length === 0) {
		return { error: 'reference-not-found' };
	}
	// The note log is needed from the page holding the earliest note of every envelope on the pages just
	// read, to the tip. That range holds every note those envelopes could open, so whoever answers
	// learns nothing the envelope pages did not already show; and it holds every later block, so it
	// holds any spend of the payment's notes (a note is spent only after it is written). Its cost
	// follows the payment's age, not the ledger's size.
	const from = referenceLogFrom([...records.values()].map((r) => Number(r.note_position)));
	// With the device's copy of the log (log-mirror.ts) brought to the tip without reading it from its
	// start, the blocks and the spent set come from it, the copy lowered to that page when it starts
	// later.
	if (log !== null && (await log.catchUp())) {
		await log.cover(from);
		return {
			claims: await rebuild(
				() => blockSource({ log }),
				wasm,
				opened,
				new Set([...spent, ...log.spent])
			)
		};
	}
	// Otherwise that range is read once, anonymously.
	const to = Number((await anon.status()).log_length);
	const range = await readNotes({ ledger: anon }, { from, to });
	const known = new Set(spent);
	for (const rec of range) {
		for (const nf of rec.nullifiers) {
			known.add(nf);
		}
	}
	// these blocks continue the device's copy when it holds everything before them
	await log?.extend({ from, to, records: range }).catch(() => undefined);
	const blocks = new Map(range.map((b) => [b.position, b]));
	return {
		claims: await rebuild(
			() => Promise.resolve((position: number) => Promise.resolve(blocks.get(position))),
			wasm,
			opened,
			known
		)
	};
};

// ---- the claim scan's place, kept on the device ----
// Finding claimable payments means trying the vetKey on every envelope in the claim log. The log
// is append-only, so a device keeps how far it has scanned and what it found, sealed like the note
// cache (sealCacheRecord: the account's vetKey-derived key), and the next scan starts there. The
// record is bound to the ledger canister and host and to the envelope just below its cursor: a
// shorter log (rewind, reinstall), another envelope at that index (a different log), another
// ledger, or a record this account cannot open is discarded and the scan starts from the first
// envelope. Correctness never depends on the record: spent flags are always recomputed from the
// current spent set, and a discarded record only costs a full scan.

const CLAIMS_CACHE_KEY = 'picp-claims-cache/v1';

interface SerializedClaim {
	part: number;
	parts: number;
	v: string;
	rcm: string;
	otkNk: string;
	position: number;
	index?: number;
	time?: string;
	note: { v: string; rho: string; rcm: string; cm: string };
	nk: string;
	nf?: string;
	pay?: PayFields;
	to?: string;
}

interface ClaimsCacheRecord {
	canisterId: string;
	host: string;
	cursor: number;
	anchor: string;
	claims: SerializedClaim[];
}

const serializeClaim = (c: FoundClaim): SerializedClaim => ({
	part: c.part,
	parts: c.parts,
	v: c.v.toString(),
	rcm: c.rcm,
	otkNk: c.otkNk,
	position: c.position,
	...(c.index !== undefined ? { index: c.index } : {}),
	...(c.time !== undefined ? { time: c.time.toString() } : {}),
	note: { v: c.note.v.toString(), rho: c.note.rho, rcm: c.note.rcm, cm: c.note.cm },
	nk: c.nk,
	...(c.nf !== undefined ? { nf: c.nf } : {}),
	...(c.pay !== undefined ? { pay: c.pay } : {}),
	...(c.to !== undefined ? { to: c.to } : {})
});

const deserializeClaim = (c: SerializedClaim): FoundClaim => ({
	part: c.part,
	parts: c.parts,
	v: BigInt(c.v),
	rcm: c.rcm,
	otkNk: c.otkNk,
	position: c.position,
	...(c.index !== undefined ? { index: c.index } : {}),
	...(c.time !== undefined ? { time: BigInt(c.time) } : {}),
	note: { v: BigInt(c.note.v), rho: c.note.rho, rcm: c.note.rcm, cm: c.note.cm },
	nk: c.nk,
	...(c.nf !== undefined ? { nf: c.nf } : {}),
	// spent is never trusted from the device: the caller recomputes it from the current spent set
	spent: false,
	...(c.pay !== undefined ? { pay: c.pay } : {}),
	...(c.to !== undefined ? { to: c.to } : {})
});

/// The envelope just below `cursor`, as hex ("genesis" at 0). Reads the whole 100-envelope page that
/// holds it and selects locally, so whoever answers learns the page and not the exact cursor (the
/// note cache's anchor does the same with its 512-block pages).
const claimsAnchor = async ({
	anon,
	cursor
}: {
	anon: PoolActor;
	cursor: number;
}): Promise<string | null> => {
	if (cursor <= 0) {
		return 'genesis';
	}
	const start = Math.floor((cursor - 1) / CLAIM_PAGE) * CLAIM_PAGE;
	const page = await anon.claim_envelopes(BigInt(start), BigInt(CLAIM_PAGE));
	const record = page.records.find((r) => Number(r.index) === cursor - 1);
	return record === undefined ? null : bytesToHex(blob(record.envelope));
};

const isClaimsCacheRecord = (value: unknown): value is ClaimsCacheRecord => {
	if (typeof value !== 'object' || value === null) {
		return false;
	}
	const r = value as Partial<ClaimsCacheRecord>;
	return (
		typeof r.canisterId === 'string' &&
		typeof r.host === 'string' &&
		typeof r.cursor === 'number' &&
		Number.isSafeInteger(r.cursor) &&
		r.cursor >= 0 &&
		typeof r.anchor === 'string' &&
		Array.isArray(r.claims)
	);
};

/// The scan's place and finds from an earlier session, or null (scan from the first envelope).
export const loadClaimsCache = async ({
	account,
	store
}: {
	account: Partial<Pick<ShieldedAccount, 'custody' | 'cacheKey'>>;
	store: CacheStore | null;
}): Promise<{ cursor: number; claims: FoundClaim[] } | null> => {
	if (store === null) {
		return null;
	}
	const record = openCacheRecord({ account, stored: await store.get(CLAIMS_CACHE_KEY) });
	if (!isClaimsCacheRecord(record)) {
		return null;
	}
	if (record.canisterId !== CANISTERS.zk_ledger || record.host !== HOST) {
		return null;
	}
	const anon = await anonymousLedger();
	const total = Number((await anon.claim_status()).total);
	if (total < record.cursor) {
		return null;
	}
	if ((await claimsAnchor({ anon, cursor: record.cursor })) !== record.anchor) {
		return null;
	}
	try {
		return { cursor: record.cursor, claims: record.claims.map(deserializeClaim) };
	} catch {
		return null;
	}
};

/// Keep the scan's place and finds for the next session. False when this account keeps no cache.
export const saveClaimsCache = async ({
	account,
	cursor,
	claims,
	store
}: {
	account: Partial<Pick<ShieldedAccount, 'custody' | 'cacheKey'>>;
	cursor: number;
	claims: FoundClaim[];
	store: CacheStore | null;
}): Promise<boolean> => {
	if (store === null) {
		return false;
	}
	const anchor = await claimsAnchor({ anon: await anonymousLedger(), cursor });
	if (anchor === null) {
		return false;
	}
	const record: ClaimsCacheRecord = {
		canisterId: CANISTERS.zk_ledger,
		host: HOST,
		cursor,
		anchor,
		claims: claims.map(serializeClaim)
	};
	const sealed = sealCacheRecord({ account, record });
	if (sealed === null) {
		return false;
	}
	await store.set(CLAIMS_CACHE_KEY, sealed);
	return true;
};

/// One claim scan: resume from `known` (this session's place), else from the device's record, else
/// from the first envelope; scan the envelopes added since; keep the result on the device. Earlier
/// finds stay known, one entry per note, each with its spent flag recomputed from `spent`. A failed
/// write leaves the record as it was: the next session then scans a little more, never less.
export const syncClaims = async ({
	account,
	store,
	known,
	spent,
	nullifierOf,
	scan
}: {
	account: Partial<Pick<ShieldedAccount, 'custody' | 'cacheKey'>>;
	store: CacheStore | null;
	known: { cursor: number; claims: FoundClaim[] } | null;
	spent: Set<string>;
	nullifierOf: (claim: FoundClaim) => string;
	scan: (from: number) => Promise<{ claims: FoundClaim[]; cursor: number }>;
}): Promise<{ cursor: number; claims: FoundClaim[]; scanned: number }> => {
	const start = known ?? (await loadClaimsCache({ account, store })) ?? { cursor: 0, claims: [] };
	const fresh = await scan(start.cursor);
	const byNote = new Map<string, FoundClaim>();
	for (const c of [...start.claims, ...fresh.claims]) {
		byNote.set(c.note.cm, { ...c, spent: spent.has(nullifierOf(c)) });
	}
	const claims = [...byNote.values()];
	if (fresh.cursor !== start.cursor || fresh.claims.length > 0) {
		await saveClaimsCache({ account, cursor: fresh.cursor, claims, store }).catch(() => false);
	}
	return { cursor: fresh.cursor, claims, scanned: fresh.cursor - start.cursor };
};

export interface PaymentGroup {
	otkNk: string;
	parts: number;
	notes: FoundClaim[];
	total: bigint;
	complete: boolean;
	reference: string | null;
	pay: PayFields | null;
}

/// Group found claims by one-time key into payments; a payment is claimable once all its parts are
/// present and unspent.
export const groupPayments = (claims: FoundClaim[]): PaymentGroup[] => {
	const byKey = new Map<string, { otkNk: string; parts: number; notes: FoundClaim[] }>();
	for (const c of claims) {
		const g = byKey.get(c.otkNk) ?? { otkNk: c.otkNk, parts: c.parts, notes: [] };
		g.notes.push(c);
		byKey.set(c.otkNk, g);
	}
	return [...byKey.values()].map((g) => {
		const notes = [...g.notes].sort((a, b) => a.part - b.part);
		const all = notes.length === g.parts && notes.every((c, k) => c.part === k);
		return {
			...g,
			notes,
			total: notes.reduce((s, c) => s + c.v, 0n),
			complete: all && notes.every((c) => !c.spent),
			// every part present: the payment's reference, as the sender was given it
			reference:
				all && notes.every((c) => Number.isSafeInteger(c.index))
					? formatReference(notes.map((c) => c.index as number))
					: null,
			// the order id, when the payer bound one (every part carries the same)
			pay: notes.find((c) => c.pay)?.pay ?? null
		};
	});
};

/// Spend two one-time notes into `to` (the claimer's own account, or the sender's when
/// cancelling). The full value minus the fee lands in one note; the second output is zero.
/// With no envelope given, privateTransferEx attaches a decoy, as on every private transfer.
export const sweepOneTime = (
	actors: { ledger: PoolActor; directory: DirectoryActor },
	wasm: Pick<ProverModule, 'field_from_seed' | 'random_field' | 'prove_transfer'>,
	keys: SpendKeys,
	to: Pick<ShieldedAccount, 'pk' | 'encPk'>,
	notes: Pick<FoundClaim, 'note' | 'nk'>[],
	{
		fee,
		envelope = null,
		bindingHex = ZERO_FIELD
	}: { fee: bigint; envelope?: Uint8Array | null; bindingHex?: string }
): Promise<{ res: MutationResult; tx: ProvedTransfer; sender: Principal }> => {
	if (notes.length !== 2) {
		throw new Error('a sweep spends exactly two one-time notes');
	}
	const total = notes[0].note.v + notes[1].note.v;
	if (total < BigInt(fee)) {
		throw new Error('payment smaller than the fee');
	}
	return privateTransferEx(actors, wasm, keys, {
		inputs: notes.map((c) => ({ note: c.note, nk: c.nk })),
		outputs: [
			{ v: total - BigInt(fee), pk: to.pk, rcm: sweepRcm(wasm, notes[0].nk), sealTo: to.encPk },
			{ v: 0n, pk: to.pk, rcm: wasm.random_field(), sealTo: to.encPk }
		],
		fee: BigInt(fee),
		envelope,
		bindingHex
	});
};

export interface PendingPayment extends PaymentGroup {
	to: string;
}

/// The sender's side: rebuild pending claimable payments from the memos in the sender's own change
/// notes (`owned` = scanNotes output, which carries each note's position and decoded memo). The
/// claim note is output_1 of the same transfer, one position before the change note, and its rho
/// is that transfer's first nullifier.
/// `senderNk` (the sender's own nk) lets a later part's memo restore the earlier parts whose change
/// notes, and memos, have been spent since: an earlier part's claim note has rho = its transfer's
/// first nullifier and rcm = claimRcm(senderNk, that nullifier), so it is the block whose commitment
/// matches those values for the amount named in the memo.
export const pendingFromMemos = async (
	wasm: Wasm,
	owned: OwnedNote[],
	spent: Set<string> = new Set<string>(),
	senderNk: string | null = null,
	log: LogMirror | null = null
): Promise<PendingPayment[]> => {
	const notes: FoundClaim[] = [];
	const memos = owned.filter((change) => change.claim?.kind === 'claimable');
	if (memos.length === 0) {
		return [];
	}
	const blockAt = await blockSource({ log });
	const seen = new Set<string>();
	const add = (n: FoundClaim): void => {
		const key = `${n.otkNk}:${n.part}`;
		if (!seen.has(key)) {
			seen.add(key);
			notes.push(n);
		}
	};
	for (const change of memos) {
		const m = change.claim as ClaimMemo;
		if (senderNk !== null && Array.isArray(m.w)) {
			const pk = wasm.shielded_address(m.otk_nk);
			// a part already found (its own memo, or an earlier walk) is not looked for again
			const missing = [...m.w.entries()].filter(([part]) => !seen.has(`${m.otk_nk}:${part}`));
			for (const [part, value] of missing) {
				const v = BigInt(value);
				const box = claimNoteBox(m.otk_nk);
				for (let position = change.position - 2; position >= 0; position--) {
					const b = await blockAt(position);
					if (b !== undefined && b.nullifiers.length > 0) {
						const [rho] = b.nullifiers;
						// this client version seals the claim note to the one-time key's box key; earlier ones
						// derived its rcm from the sender's key
						const sealed = openEnvelope(box.secretKey, hexToBytes(b.ciphertext));
						const rcm =
							sealed !== null && sealed.v === v ? sealed.rcm : claimRcm(wasm, senderNk, rho);
						if (wasm.note_commitment_hex(v, pk, rho, rcm) === b.commitment) {
							const nf = wasm.note_nullifier_hex(m.otk_nk, rho);
							add({
								otkNk: m.otk_nk,
								part,
								parts: m.parts,
								v,
								rcm,
								to: m.to,
								position,
								note: { v, rho, rcm, cm: b.commitment },
								nk: m.otk_nk,
								spent: spent.has(nf)
							});
							break;
						}
					}
				}
			}
		}
		const block = await blockAt(change.position - 1);
		if (block !== undefined) {
			const [rho] = block.nullifiers;
			const pk = wasm.shielded_address(m.otk_nk);
			const cm = wasm.note_commitment_hex(BigInt(m.v), pk, rho, m.rcm);
			if (cm === block.commitment) {
				const nf = wasm.note_nullifier_hex(m.otk_nk, rho);
				add({
					otkNk: m.otk_nk,
					part: m.part,
					parts: m.parts,
					v: BigInt(m.v),
					rcm: m.rcm,
					to: m.to,
					position: change.position - 1,
					note: { v: BigInt(m.v), rho, rcm: m.rcm, cm },
					nk: m.otk_nk,
					spent: spent.has(nf)
				});
			}
		}
	}
	return groupPayments(notes).map((g) => ({ ...g, to: g.notes[0].to ?? '' }));
};

export const recipientPrincipal = (text: string): Principal => Principal.fromText(text);
