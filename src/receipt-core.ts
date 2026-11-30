// Payment receipts: one payment shown to a third party, and nothing else.
//
// A receipt is the opening of the note a payment created: its amount, the principal it was paid to,
// the order id, and the randomness that binds them to the note's commitment on the public log. A
// shop's support desk, an accountant or a dispute handler checks it with checkReceipt: anonymous
// reads of the public log and the directory, no keys. It shows that one payment and nothing more:
// no balance, no other payment, no key, and not who paid (the payer stays private). Only a party to
// the payment can make one (the payer or the person paid), and making one is always their choice.
// The idea is Zcash's payment disclosure (ZIP-311) and Monero's tx proof, on this ledger's notes.
//
// What a check proves, for a payment straight into a private balance ("direct"): the note at the
// reference's log position is output 1 of a private transfer, and its commitment opens to
// (amount, the recipient's shielded address from the directory, rho = the transfer's first
// nullifier, rcm), where rcm = paymentRcm(seed, order id). The commitment binds the amount and the
// address; rcm binds the order id. Changing any field, or pointing the reference elsewhere, breaks
// the commitment.
//
// For a claimable payment (the recipient had no private balance yet), the money first sits in
// notes owned by a one-time key and lands in the recipient's balance when they claim it. A receipt
// exists once it is claimed: it names the one-time key (spent, so worth nothing any more), opens
// each part's note at the claim log positions of the reference (rcm binding the order id), and
// opens the note the claim created for the recipient, whose transfer spent exactly those parts.
// Before the claim there is no receipt: proving where an unclaimed payment is would mean handing
// out the key that can still move it.
import { Principal } from '@icp-sdk/core/principal';
import type { ShieldedAccount } from './account.js';
import { claimNoteBox, formatNoteReference, parsePaymentReference, sweepRcm } from './claims.js';
import { BLOCKS_PER_PAGE } from './config.js';
import type { ClaimRecord } from './declarations/zk_ledger_h.types.js';
import { bytesToHex, hexToBytes } from './hex.js';
import type { DirectoryActor } from './ic.js';
import type { PoolActor } from './pool-interface.js';
import type { ProverModule } from './prover-module.js';
import {
	boundOrderId,
	openEnvelope,
	orderIdFrom,
	paymentRcm,
	readNotes,
	type LogRecord,
	type OrderBytes,
	type PaidRecord,
	type PayFields,
	type ReceivedRecord
} from './wallet.js';

export const RECEIPT_TYPE = 'menese-payment-receipt';
export const RECEIPT_VERSION = 1;
const CLAIM_PAGE = 100;
const HEX32 = /^[0-9a-f]{64}$/;

type Wasm = Pick<
	ProverModule,
	'field_from_seed' | 'note_commitment_hex' | 'note_nullifier_hex' | 'shielded_address'
>;

/// The opening of one note: from the payment seed (and the order id), or its rcm as is.
export interface NoteOpening {
	seed?: string;
	rcm?: string;
}
export interface ClaimablePartOpening extends NoteOpening {
	v: string;
}

/// A payment receipt (version 1), as made by the engine and checked by checkReceipt.
export interface Receipt {
	type: typeof RECEIPT_TYPE;
	version: typeof RECEIPT_VERSION;
	ledger: string;
	reference: string;
	recipient: string;
	amountE8s: string;
	orderId: string | null;
	orderIdHex: string | null;
	kind: 'direct' | 'claimable';
	direct?: NoteOpening;
	claimable?: {
		otk: string;
		parts: ClaimablePartOpening[];
		sweep: { position: number; rcm: string };
	};
}

/// What a valid receipt proves.
export interface ProvedPayment {
	reference: string;
	recipient: string;
	amountE8s: bigint;
	orderId: string | Uint8Array | null;
	kind: 'direct' | 'claimable';
	receivedAt: number | null;
}
export type ReceiptCheck =
	| { valid: true; reason: null; payment: ProvedPayment }
	| { valid: false; reason: string; payment: null };

// A receipt arrives from outside (a file, a message, a support ticket): every field is checked.
type UntrustedReceipt = Partial<Record<keyof Receipt, unknown>>;

const asOrder = (receipt: UntrustedReceipt): { order: OrderBytes | null } | { error: string } => {
	if (
		receipt.orderId !== undefined &&
		receipt.orderId !== null &&
		receipt.orderIdHex !== undefined &&
		receipt.orderIdHex !== null
	) {
		return { error: 'the receipt gives the order id twice' };
	}
	if (receipt.orderId !== undefined && receipt.orderId !== null) {
		if (typeof receipt.orderId !== 'string') {
			return { error: 'orderId is not text' };
		}
		const bytes = new TextEncoder().encode(receipt.orderId);
		if (bytes.length === 0 || bytes.length > 32) {
			return { error: 'orderId length' };
		}
		return { order: { bytes, t: 0 } };
	}
	if (receipt.orderIdHex !== undefined && receipt.orderIdHex !== null) {
		if (
			typeof receipt.orderIdHex !== 'string' ||
			!/^([0-9a-f]{2}){1,32}$/.test(receipt.orderIdHex)
		) {
			return { error: 'orderIdHex is not hex of 1 to 32 bytes' };
		}
		return { order: { bytes: hexToBytes(receipt.orderIdHex), t: 1 } };
	}
	return { order: null };
};

/// The order id fields of a receipt for sealed payment fields `pay` (or none).
export const orderFields = (
	pay: PayFields | null | undefined
): { orderId: string | null; orderIdHex: string | null } => {
	const id = orderIdFrom(pay);
	if (id === null) {
		return { orderId: null, orderIdHex: null };
	}
	return typeof id === 'string'
		? { orderId: id, orderIdHex: null }
		: { orderId: null, orderIdHex: bytesToHex(id) };
};

const isAmount = (text: unknown): text is string =>
	typeof text === 'string' && /^(0|[1-9]\d{0,19})$/.test(text);

const isObject = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null;

/// The rcm a receipt claims for one note: from the payment seed and the order id, or (payments made
/// by earlier client versions, which carry no order id) given as is.
const rcmOf = (wasm: Wasm, opening: unknown, order: OrderBytes | null): string | null => {
	if (isObject(opening) && typeof opening.seed === 'string' && HEX32.test(opening.seed)) {
		return paymentRcm(wasm, opening.seed, order);
	}
	if (
		isObject(opening) &&
		typeof opening.rcm === 'string' &&
		HEX32.test(opening.rcm) &&
		order === null
	) {
		return opening.rcm;
	}
	return null;
};

/// The blocks on the 512-aligned pages holding `positions` (whole pages: whoever answers learns only
/// the pages, the same camouflage as every other log read), by position.
const blocksAt = async (
	ledger: PoolActor,
	positions: number[]
): Promise<Map<number, LogRecord>> => {
	const total = Number((await ledger.status()).log_length);
	const out = new Map<number, LogRecord>();
	const starts = [
		...new Set(positions.map((p) => Math.floor(p / BLOCKS_PER_PAGE) * BLOCKS_PER_PAGE))
	];
	for (const start of starts) {
		if (start < total) {
			for (const b of await readNotes(
				{ ledger },
				{ from: start, to: Math.min(start + BLOCKS_PER_PAGE, total) }
			)) {
				out.set(b.position, b);
			}
		}
	}
	return out;
};

const claimRecords = async (
	ledger: PoolActor,
	indices: number[]
): Promise<Map<number, ClaimRecord>> => {
	const out = new Map<number, ClaimRecord>();
	for (const start of [...new Set(indices.map((i) => Math.floor(i / CLAIM_PAGE) * CLAIM_PAGE))]) {
		const page = await ledger.claim_envelopes(BigInt(start), BigInt(CLAIM_PAGE));
		for (const r of page.records) {
			out.set(Number(r.index), r);
		}
	}
	return out;
};

const shieldedAddressOf = async (
	directory: DirectoryActor,
	principalText: string
): Promise<string | null> => {
	let principal: Principal;
	try {
		principal = Principal.fromText(principalText);
	} catch {
		return null;
	}
	const [entry] = await directory.lookup_certified(principal);
	return entry === undefined ? null : entry.shielded_pk;
};

/// Check a receipt against the public log. `actors` = { ledger, directory }, anonymous
/// (ic.ts anonymousActorsAt); `wasm` = the prover module (only its pure functions are used:
/// commitments, nullifiers, addresses). Returns { valid, reason, payment }: `reason` names the
/// first check that failed; `payment` is what the receipt proves, when valid.
export const checkReceipt = async (
	receipt: unknown,
	{
		actors,
		wasm,
		ledgerId
	}: { actors: { ledger: PoolActor; directory: DirectoryActor }; wasm: Wasm; ledgerId: string }
): Promise<ReceiptCheck> => {
	const fail = (reason: string): ReceiptCheck => ({ valid: false, reason, payment: null });
	if (!isObject(receipt)) {
		return fail('not a receipt');
	}
	const r = receipt as UntrustedReceipt;
	if (r.type !== RECEIPT_TYPE || r.version !== RECEIPT_VERSION) {
		return fail('not a receipt of this version');
	}
	if (r.ledger !== ledgerId) {
		return fail('the receipt is for another ledger');
	}
	if (!isAmount(r.amountE8s)) {
		return fail('amount is not a whole number of e8s');
	}
	const amount = BigInt(r.amountE8s);
	const asked = asOrder(r);
	if ('error' in asked) {
		return fail(asked.error);
	}
	const { order } = asked;
	const ref = typeof r.reference === 'string' ? parsePaymentReference(r.reference) : null;
	if (ref === null || typeof r.reference !== 'string') {
		return fail('the reference is malformed or its check digit fails');
	}
	const pk =
		typeof r.recipient === 'string' ? await shieldedAddressOf(actors.directory, r.recipient) : null;
	if (pk === null || pk === '' || typeof r.recipient !== 'string') {
		return fail('the recipient has no private address in the directory');
	}
	const proved = {
		reference: r.reference,
		recipient: r.recipient,
		amountE8s: amount,
		orderId: order ? (order.t === 1 ? order.bytes : (r.orderId as string)) : null
	};

	if (ref.kind === 'direct') {
		if (r.kind !== 'direct' || !r.direct) {
			return fail("the reference is a direct payment's, the receipt is not");
		}
		const rcm = rcmOf(wasm, r.direct, order);
		if (rcm === null) {
			return fail('the receipt has no valid opening');
		}
		const block = (await blocksAt(actors.ledger, [ref.position])).get(ref.position);
		if (block === undefined) {
			return fail('nothing at that log position');
		}
		if (block.origin !== 'confidential_transfer' || block.nullifiers.length !== 2) {
			return fail('the note at that position was not made by a private transfer');
		}
		const [rho] = block.nullifiers; // output 1's rho is its transfer's first nullifier
		if (wasm.note_commitment_hex(amount, pk, rho, rcm) !== block.commitment) {
			return fail('the note at that position does not open to this amount, recipient and order id');
		}
		return {
			valid: true,
			reason: null,
			payment: { ...proved, kind: 'direct', receivedAt: block.time }
		};
	}

	if (r.kind !== 'claimable' || !r.claimable) {
		return fail("the reference is a claimable payment's, the receipt is not");
	}
	const c = isObject(r.claimable) ? r.claimable : {};
	if (
		typeof c.otk !== 'string' ||
		!HEX32.test(c.otk) ||
		!Array.isArray(c.parts) ||
		c.parts.length !== ref.indices.length ||
		c.parts.length !== 2
	) {
		return fail("the receipt's claimable fields are malformed");
	}
	const sweepOpening = c.sweep;
	if (
		!isObject(sweepOpening) ||
		!Number.isSafeInteger(sweepOpening.position) ||
		typeof sweepOpening.rcm !== 'string' ||
		!HEX32.test(sweepOpening.rcm)
	) {
		return fail('the receipt does not say where the payment landed');
	}
	const sweepPositionAt = sweepOpening.position as number;
	const sweepRcmHex = sweepOpening.rcm;
	const otkHex = c.otk;
	const parts = c.parts as unknown[];
	const records = await claimRecords(actors.ledger, ref.indices);
	const positions = ref.indices.map((i) => {
		const rec = records.get(i);
		return rec === undefined ? null : Number(rec.note_position);
	});
	if (positions.some((p) => p === null)) {
		return fail("no claim envelope at the reference's index");
	}
	const known = positions as number[];
	const blocks = await blocksAt(actors.ledger, [...known, sweepPositionAt]);
	const otkPk = wasm.shielded_address(otkHex);
	const nfs: string[] = [];
	for (let k = 0; k < parts.length; k++) {
		const part = parts[k];
		if (!isObject(part) || !isAmount(part.v)) {
			return fail(`part ${k}: amount is malformed`);
		}
		const rcm = rcmOf(wasm, part, order);
		if (rcm === null) {
			return fail(`part ${k}: the receipt has no valid opening`);
		}
		const block = blocks.get(known[k]);
		if (
			block === undefined ||
			block.origin !== 'confidential_transfer' ||
			block.nullifiers.length !== 2
		) {
			return fail(`part ${k}: no private transfer at its log position`);
		}
		const [rho] = block.nullifiers;
		if (wasm.note_commitment_hex(BigInt(part.v), otkPk, rho, rcm) !== block.commitment) {
			return fail(`part ${k}: the note does not open to this amount and order id`);
		}
		nfs.push(wasm.note_nullifier_hex(otkHex, rho));
	}
	const sweep = blocks.get(sweepPositionAt);
	if (
		sweep === undefined ||
		sweep.origin !== 'confidential_transfer' ||
		sweep.nullifiers.length !== 2
	) {
		return fail('no private transfer where the payment is said to have landed');
	}
	const spends = new Set(sweep.nullifiers);
	if (!nfs.every((nf) => spends.has(nf)) || spends.size !== nfs.length) {
		return fail('the transfer there did not spend this payment');
	}
	if (wasm.note_commitment_hex(amount, pk, sweep.nullifiers[0], sweepRcmHex) !== sweep.commitment) {
		return fail('the payment did not land with this recipient for this amount');
	}
	return {
		valid: true,
		reason: null,
		payment: { ...proved, kind: 'claimable', receivedAt: sweep.time }
	};
};

// ---- making receipts (engine side) ----

const receiptOf = (
	ledgerId: string,
	reference: string,
	recipient: string,
	amount: bigint,
	pay: PayFields | null,
	body: Pick<Receipt, 'kind' | 'direct' | 'claimable'>
): Receipt => ({
	type: RECEIPT_TYPE,
	version: RECEIPT_VERSION,
	ledger: ledgerId,
	reference,
	recipient,
	amountE8s: amount.toString(),
	...orderFields(pay),
	...body
});

/// The person paid: a direct payment found in its own scan (wallet.ts receivedIn record).
export const receiptForReceived = (
	ledgerId: string,
	recipient: string,
	rec: ReceivedRecord
): Receipt => {
	const opening: NoteOpening = rec.pay ? { seed: rec.pay.s } : { rcm: rec.rcm };
	return receiptOf(ledgerId, formatNoteReference(rec.position), recipient, rec.v, rec.pay ?? null, {
		kind: 'direct',
		direct: opening
	});
};

/// The payer: a direct payment it made, from the record in its change note (output 2 of the same
/// transfer, opened from the public log with its own key, spent or not).
export const receiptForPaid = async (
	ledgerId: string,
	actors: { ledger: PoolActor },
	wasm: Wasm,
	account: Pick<ShieldedAccount, 'encSk' | 'pk'>,
	position: number
): Promise<Receipt> => {
	const blocks = await blocksAt(actors.ledger, [position, position + 1]);
	const change = blocks.get(position + 1);
	const note =
		change === undefined ? null : openEnvelope(account.encSk, hexToBytes(change.ciphertext));
	if (
		change === undefined ||
		note === null ||
		wasm.note_commitment_hex(note.v, account.pk, note.rho, note.rcm) !== change.commitment ||
		note.paid === undefined
	) {
		throw new Error('This account did not make that payment, or made it before receipts existed.');
	}
	const m: PaidRecord = note.paid;
	return receiptOf(ledgerId, formatNoteReference(position), m.to, BigInt(m.v), m, {
		kind: 'direct',
		direct: { seed: m.s }
	});
};

/// One part of a claimable payment as a receipt needs it.
export interface ReceiptPart {
	v: bigint;
	note: { rho: string; rcm: string };
	pay?: PayFields;
	nf?: string;
}

/// A claimed claimable payment. `parts` are its claim notes in part order ({ v, note: { rho, rcm },
/// pay }), `otk` its one-time key; `sweep` = { position, rcm } of the note the claim made.
export const receiptForClaimed = (
	ledgerId: string,
	reference: string,
	recipient: string,
	otk: string,
	parts: ReceiptPart[],
	sweep: { position: number; rcm: string },
	amount: bigint
): Receipt => {
	const pay = parts.find((p) => p.pay)?.pay ?? null;
	return receiptOf(ledgerId, reference, recipient, amount, pay, {
		kind: 'claimable',
		claimable: {
			otk,
			parts: parts.map((p) => ({
				v: p.v.toString(),
				...(p.pay ? { seed: p.pay.s } : { rcm: p.note.rcm })
			})),
			sweep
		}
	});
};

/// Where a claimable payment's parts were spent and by whom it was claimed: `spentAt` maps a
/// nullifier to the log position of the transfer's output 1 that spent it. Returns the sweep block's
/// position, or null when the payment has not been spent.
export const sweepPosition = (
	parts: { nf?: string }[],
	spentAt: Map<string, number>
): number | null => {
	const at = parts.map((p) => (p.nf === undefined ? undefined : spentAt.get(p.nf)));
	if (at.some((p) => p === undefined)) {
		return null;
	}
	return at.every((p) => p === at[0]) ? (at[0] as number) : null;
};

/// The rcm of the claim note for `amount` at `position` owned by this account's key, read from the
/// log; null if it is not this account's.
export const ownNoteRcm = async (
	actors: { ledger: PoolActor },
	wasm: Wasm,
	account: Pick<ShieldedAccount, 'encSk' | 'pk'>,
	position: number
): Promise<{ rcm: string; v: bigint } | null> => {
	const block = (await blocksAt(actors.ledger, [position])).get(position);
	const note =
		block === undefined ? null : openEnvelope(account.encSk, hexToBytes(block.ciphertext));
	if (
		block === undefined ||
		note === null ||
		wasm.note_commitment_hex(note.v, account.pk, note.rho, note.rcm) !== block.commitment
	) {
		return null;
	}
	return { rcm: note.rcm, v: note.v };
};

/// The payer of a claimable payment: rebuild its parts from the payer's own change notes (each part
/// transfer's output 2 holds the claim memo) and the claim notes' sealed fields.
export const payerClaimableParts = async (
	actors: { ledger: PoolActor },
	wasm: Wasm,
	account: Pick<ShieldedAccount, 'encSk' | 'pk'>,
	indices: number[]
): Promise<{ otk: string; to: string; parts: ReceiptPart[] }> => {
	const records = await claimRecords(actors.ledger, indices);
	const positions = indices.map((i) => {
		const rec = records.get(i);
		return rec === undefined ? null : Number(rec.note_position);
	});
	if (positions.some((p) => p === null)) {
		throw new Error('No payment at that reference.');
	}
	const known = positions as number[];
	const blocks = await blocksAt(
		actors.ledger,
		known.flatMap((p) => [p, p + 1])
	);
	const parts: ReceiptPart[] = [];
	let memo: { otk_nk: string; to: string } | null = null;
	for (let k = 0; k < known.length; k++) {
		const change = blocks.get(known[k] + 1);
		const own =
			change === undefined ? null : openEnvelope(account.encSk, hexToBytes(change.ciphertext));
		if (
			change === undefined ||
			own === null ||
			wasm.note_commitment_hex(own.v, account.pk, own.rho, own.rcm) !== change.commitment ||
			own.claim === undefined ||
			own.claim.kind !== 'claimable'
		) {
			throw new Error('This account did not send that payment.');
		}
		const partMemo = own.claim;
		// As in the released SDK: `memo` is this part's own memo, so the otk_nk comparison below holds by
		// construction. A receipt mixing parts of two payments is still refused, by checkReceipt, which the
		// engine runs on every receipt before handing it out.
		memo = partMemo;
		const block = blocks.get(known[k]);
		if (block === undefined) {
			throw new Error('This account did not send that payment.');
		}
		const [rho] = block.nullifiers;
		const sealed = openEnvelope(
			claimNoteBox(partMemo.otk_nk).secretKey,
			hexToBytes(block.ciphertext)
		);
		const pay = sealed !== null && boundOrderId(wasm, sealed).bound ? (sealed.pay ?? null) : null;
		// each part's change note records that part (claims.ts sendClaimable memo)
		if (partMemo.part !== k || partMemo.otk_nk !== memo.otk_nk) {
			throw new Error('This account did not send that payment.');
		}
		const v = sealed !== null && sealed.v === BigInt(partMemo.v) ? sealed.v : BigInt(partMemo.v);
		const rcm = sealed !== null && sealed.v === v ? sealed.rcm : partMemo.rcm;
		parts.push({
			v,
			note: { rho, rcm },
			nf: wasm.note_nullifier_hex(partMemo.otk_nk, rho),
			...(pay ? { pay } : {})
		});
	}
	if (memo === null) {
		throw new Error('No payment at that reference.');
	}
	return { otk: memo.otk_nk, to: memo.to, parts };
};

/// The deterministic rcm of the note a claim made with this client version (claims.ts sweepRcm).
export const claimedNoteRcm = (wasm: Pick<ProverModule, 'field_from_seed'>, otk: string): string =>
	sweepRcm(wasm, otk);
