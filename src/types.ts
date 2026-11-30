// The contract between a wallet's screens and the private-balance engine.
//
// The screens never touch note secrets, proofs or keys. Amounts are always e8s (ICP has 8 decimals).

export type StepId = 'keys' | 'prepare' | 'approve' | 'prove' | 'submit' | 'confirm';

/// One stage of an action, reported as it happens. `fraction` is 0..1 within the whole action.
export interface Progress {
	step: StepId;
	fraction: number;
	/// Bytes downloaded / total during the one-time key download.
	bytes?: { done: number; total: number };
}

export type OnProgress = (p: Progress) => void;

export interface IncomingPayment {
	id: string;
	amountE8s: bigint;
	/// The payment reference ("6-1-9").
	reference?: string;
	/// ms since epoch, from the ledger's claim log
	receivedAt: number;
}

/// What engine.findPayment found for a payment reference.
export type FindPaymentResult =
	| { payment: IncomingPayment }
	| {
			error:
				| 'reference-invalid'
				| 'reference-direct'
				| 'reference-not-found'
				| 'payment-incomplete'
				| 'payment-settled'
				| 'payment-below-fee';
	  };

export interface Fees {
	/// Flat protocol fee per private send.
	sendE8s: bigint;
	/// Protocol fee on moving out, in basis points of the amount moved out.
	moveOutBps: number;
	/// ICP ledger fee per token transfer (0.0001 ICP).
	ledgerE8s: bigint;
}

/// A payment this account sent that the recipient has not claimed yet; the sender can take it back.
export interface PendingSent {
	id: string;
	to: string;
	amountE8s: bigint;
}

/// What an action will cost and take, worked out before anything is sent.
export interface Quote {
	possible: boolean;
	reason: string | null;
	/// fees taken from the private balance
	privateFeesE8s: bigint;
	/// ICP network fees taken from the ICP balance (preparing a balance held in one note)
	publicFeesE8s: bigint;
	/// the recipient has no private balance yet: the payment goes as a claimable payment
	claimable: boolean;
	steps: StepId[];
}

export interface SendResult {
	/// true when the recipient has never used a private balance: they claim it when they next sign in
	claimable: boolean;
	/// The payment's reference: "48213-0-7" for a payment straight into a private balance (log
	/// position, output slot 0, check digit), "6-1-9" for a claimable payment (claim log index, offset
	/// of the second part, check digit). It is safe to share: it opens nothing and shows no amount.
	reference: string;
}

/// One payment this account received.
export interface ReceivedPayment {
	/// The same reference the payer got from sendPrivately.
	reference: string;
	/// What arrived in this account's private balance (for a claimable payment: what lands when it is claimed).
	amountE8s: bigint;
	/// The order id the payer attached (string or bytes, as they gave it), or null.
	orderId: string | Uint8Array | null;
	/// ms since epoch, the ledger's time for the payment
	receivedAt: number;
	/// "paid": in this account's private balance. "claimable": waiting to be claimed with
	/// engine.claim; until then the payer can still take it back. "takenBack": the payer took it back
	/// before it was claimed. Release an order only on "paid".
	status: 'paid' | 'claimable' | 'takenBack';
	/// "direct" (paid straight into this account's private balance) or "claimable".
	kind: 'direct' | 'claimable';
	/// For a claimable payment waiting to be claimed: the id to pass to engine.claim. Otherwise null.
	claimId: string | null;
}

export type { Receipt } from './receipt-core.js';

export const E8S = 100_000_000n;

/// e8s as ICP text with at most `maxDecimals` decimals ("1.5", "0.0001").
export const formatIcp = (e8s: bigint, maxDecimals = 4): string => {
	const negative = e8s < 0n;
	const v = negative ? -e8s : e8s;
	const whole = v / E8S;
	const frac = (v % E8S).toString().padStart(8, '0').slice(0, maxDecimals).replace(/0+$/, '');
	const wholeText = whole.toLocaleString('en-US');
	return `${negative ? '−' : ''}${frac === '' ? wholeText : `${wholeText}.${frac}`}`;
};

/// Parses what a person types ("1", "1.5", "0,25") into e8s; null when it is not a valid amount.
export const parseIcp = (text: string): bigint | null => {
	const t = text.trim().replace(',', '.');
	if (!/^\d*(\.\d{0,8})?$/.test(t) || t === '' || t === '.') {
		return null;
	}
	const [w, f = ''] = t.split('.');
	return BigInt(w === '' ? '0' : w) * E8S + BigInt(`${f}00000000`.slice(0, 8));
};

/// The fee of moving `amountE8s` out of the private balance: the ledger rounds the protocol share up.
export const moveOutFee = (amountE8s: bigint, fees: Fees): bigint => {
	const share = (amountE8s * BigInt(fees.moveOutBps) + 9_999n) / 10_000n;
	return share + fees.ledgerE8s;
};
