// The work a free deposit or private send carries under the pools' proof gate.
//
// The hardening release (MPV proposals H1 and H2) verifies a proof sent without cycles only if the call
// carries work: SHA-256(domain || pool id || epoch || digest of the argument || work) must have at least
// `difficulty` leading zero bits. The difficulty starts at 0 (no work) and rises only while forged proofs
// fail on the free path. Every function here reproduces the pool's own ProofGate.mo byte for byte; each
// value is length-prefixed (4 bytes, big-endian) except the fixed 8-byte integers.
import { Actor } from '@icp-sdk/core/agent';
import type { Principal } from '@icp-sdk/core/principal';
import { sha256 } from '@noble/hashes/sha2';
import type { Account } from './declarations/zk_ledger_h.types.js';
import {
	errorText,
	HARDENING,
	poolInterfaceOf,
	toPrincipal,
	type ConfidentialTransferArgs,
	type PoolActor,
	type ShieldArgs
} from './pool-interface.js';

export const POOL_DOMAIN = 'picp-pool-work/v1';
export const MAX_WORK_BYTES = 32;

type Hash = ReturnType<typeof sha256.create>;
type Bytes = Uint8Array | number[];
type Opt<T> = [] | [T];

const utf8 = new TextEncoder();
const bytes = (b: Bytes): Uint8Array => (b instanceof Uint8Array ? b : Uint8Array.from(b));
const opt = <T>(o: Opt<T> | undefined): T | null =>
	Array.isArray(o) && o.length > 0 ? (o[0] as T) : null;

const u32be = (n: number): Uint8Array => {
	if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) {
		throw new Error('length out of range');
	}
	return Uint8Array.of(n >>> 24, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
};
const u64be = (x: bigint | number): Uint8Array => {
	let v = BigInt(x);
	if (v < 0n || v >= 1n << 64n) {
		throw new Error('integer out of the 64-bit range');
	}
	const out = new Uint8Array(8);
	for (let i = 7; i >= 0; i--) {
		out[i] = Number(v & 0xffn);
		v >>= 8n;
	}
	return out;
};

/// The serialization ProofGate.mo writes into its digests.
class Writer {
	readonly h: Hash;
	constructor(h: Hash = sha256.create()) {
		this.h = h;
	}
	raw(b: Uint8Array): this {
		this.h.update(b);
		return this;
	}
	u8(x: number): this {
		return this.raw(Uint8Array.of(x));
	}
	u64(x: bigint | number): this {
		return this.raw(u64be(x));
	}
	field(b: Bytes): this {
		const v = bytes(b);
		return this.raw(u32be(v.length)).raw(v);
	}
	text(t: string): this {
		return this.field(utf8.encode(t));
	}
	optField(b: Bytes | null): this {
		return b === null ? this.u8(0) : this.u8(1).field(b);
	}
	optU64(x: bigint | null): this {
		return x === null ? this.u8(0) : this.u8(1).u64(x);
	}
	sum(): Uint8Array {
		return this.h.digest();
	}
}

/// Every field of a `shield` argument but `work`, in declaration order (ProofGate.shieldDigest).
export const shieldDigest = (a: ShieldArgs): Uint8Array =>
	new Writer()
		.text('shield')
		.u64(a.value)
		.optField(opt(a.from_subaccount))
		.u64(a.created_at_time)
		.field(a.client_nonce)
		.field(a.commitment)
		.field(a.ephemeral_key)
		.field(a.note_ciphertext)
		.text(a.proof_hex)
		.sum();

/// Every field of a `confidential_transfer` argument but `work`, in declaration order
/// (ProofGate.transferDigest).
export const transferDigest = (a: ConfidentialTransferArgs): Uint8Array => {
	const w = new Writer()
		.text('confidential_transfer')
		.field(a.anchor)
		.field(a.nullifier_1)
		.field(a.nullifier_2);
	for (const o of [a.output_1, a.output_2]) {
		w.field(o.commitment).field(o.ephemeral_key).field(o.note_ciphertext);
	}
	w.u64(a.fee).u64(a.v_pub_out);
	const r: Account | null = opt(a.recipient);
	if (r === null) {
		w.u8(0);
	} else {
		w.u8(1).field(toPrincipal(r.owner).toUint8Array()).optField(opt(r.subaccount));
	}
	return w.optU64(opt(a.created_at_time)).text(a.proof_hex).optField(opt(a.claim_envelope)).sum();
};

const prefix = (pool: Principal | string, epoch: bigint | number, argDigest: Uint8Array): Writer =>
	new Writer()
		.text(POOL_DOMAIN)
		.field(toPrincipal(pool).toUint8Array())
		.u64(epoch)
		.field(argDigest);

/// The work hash the pool checks (ProofGate.workHash).
export const workHash = (
	pool: Principal | string,
	epoch: bigint | number,
	argDigest: Uint8Array,
	work: Uint8Array
): Uint8Array => prefix(pool, epoch, argDigest).field(work).sum();

export const leadingZeroBits = (b: Uint8Array): number => {
	let n = 0;
	for (const x of b) {
		if (x === 0) {
			n += 8;
		} else {
			let y = x;
			while (y < 0x80) {
				n += 1;
				y <<= 1;
			}
			return n;
		}
	}
	return n;
};

export type Solver = (
	pool: Principal | string,
	epoch: bigint,
	argDigest: Uint8Array,
	difficulty: number
) => Promise<Uint8Array>;

/// The smallest counter (8 bytes, big-endian) whose work hash has at least `difficulty` leading zero bits.
/// Yields to the event loop every `yieldEvery` tries, so the screen stays responsive at high difficulty.
export const solveWork = async (
	pool: Principal | string,
	epoch: bigint | number,
	argDigest: Uint8Array,
	difficulty: number,
	{ yieldEvery = 20_000 }: { yieldEvery?: number } = {}
): Promise<Uint8Array> => {
	if (difficulty <= 0) {
		return new Uint8Array(0);
	}
	if (difficulty > 8 * 32) {
		throw new Error('difficulty out of range');
	}
	const base = prefix(pool, epoch, argDigest).h;
	for (let n = 0n; ; n++) {
		const work = u64be(n);
		const h = new Writer(base.clone()).field(work).sum();
		if (leadingZeroBits(h) >= difficulty) {
			return work;
		}
		if (n % BigInt(yieldEvery) === 0n && n > 0n) {
			await new Promise((r) => setTimeout(r, 0));
		}
	}
};

export const GATE_BUSY =
	'The pool is refusing free proofs for the rest of this minute after failed ones; try again in a minute.';

// A call the pool refused before verifying, so nothing moved: its gate needed work it did not have.
const workRefused = (res: MutationResult | undefined): boolean => res?.outcome === 'REJECT:work';
const budgetSpent = (res: MutationResult | undefined): boolean =>
	res?.outcome === 'REJECT:proof-budget-spent';
// The pool's `inspect` refusing the ingress message: it never ran.
const INSPECT_REFUSAL = /rejected the message|inspect/i;

type MutationResult = Awaited<ReturnType<PoolActor['shield']>>;

export type GatedMethod = 'shield' | 'confidential_transfer';
type GatedArgs<M extends GatedMethod> = M extends 'shield' ? ShieldArgs : ConfidentialTransferArgs;

const send = <M extends GatedMethod>(
	ledger: PoolActor,
	method: M,
	args: GatedArgs<M>
): Promise<MutationResult> =>
	method === 'shield'
		? ledger.shield(args as ShieldArgs)
		: ledger.confidential_transfer(args as ConfidentialTransferArgs);

/// Send `shield` or `confidential_transfer` on a pool actor, with the work its gate asks for. On the live
/// interface the argument goes as it is (`work` is not part of it). On the hardening interface the gate
/// is read first; at difficulty 0 no work is attached. A call the pool refuses for its work (the epoch
/// moved between the read and the call) is solved again and sent once more; nothing else is resent.
export const sendWithWork = async <M extends GatedMethod>(
	ledger: PoolActor,
	method: M,
	args: GatedArgs<M>,
	{ solve = solveWork }: { solve?: Solver } = {}
): Promise<MutationResult> => {
	if (method !== 'shield' && method !== 'confidential_transfer') {
		throw new Error(`no proof gate on ${String(method)}`);
	}
	if ((await poolInterfaceOf(ledger)) !== HARDENING) {
		return send(ledger, method, args);
	}
	const pool = Actor.canisterIdOf(ledger);
	const digest =
		method === 'shield'
			? shieldDigest(args as ShieldArgs)
			: transferDigest(args as ConfidentialTransferArgs);
	for (let attempt = 0; ; attempt++) {
		const gate = await ledger.forged_proof_guard_status();
		if (gate.budget_spent) {
			throw new Error(GATE_BUSY);
		}
		const d = Number(gate.difficulty);
		const work: [] | [Uint8Array] = d === 0 ? [] : [await solve(pool, gate.epoch, digest, d)];
		let res: MutationResult;
		try {
			res = await send(ledger, method, { ...args, work });
		} catch (e: unknown) {
			if (attempt === 0 && INSPECT_REFUSAL.test(errorText(e))) {
				continue;
			}
			throw e;
		}
		if (budgetSpent(res)) {
			throw new Error(GATE_BUSY);
		}
		if (!(attempt === 0 && workRefused(res))) {
			return res;
		}
	}
};
