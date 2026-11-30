// menese-shielded-icp — private ICP for Internet Computer wallets.
//
// Shield ICP into a private balance, send it privately to any principal (straight into a private
// balance, or as a claimable payment the recipient picks up on their next sign-in), take an unclaimed
// payment back, move ICP back out, and make or check payment receipts. Proofs are made on the device;
// the account's keys derive from the wallet's own sign-in through vetKeys and never leave memory.

export type { ShieldedAccount } from './account.js';
export { isPrivateEnabled, markPrivateEnabled } from './enabled.js';
export {
	PrivateEngine,
	compileWasm,
	publicBalanceOf,
	type PrivateEngineInit,
	type SendArgs,
	type Snapshot,
	type WasmLocation,
	type ZkNetwork
} from './engine.js';
export type { KeysetStore } from './keyset-cache.js';
export { KEYSET_CACHE_DB, NOTE_CACHE_DB, clearLocalData } from './local-data.js';
export { ICP_LEDGER, SHIELDED_DIRECTORY, SHIELDED_LEDGER, mainnet } from './mainnet.js';
export type { Receipt } from './receipt-core.js';
export {
	checkReceipt,
	verifyReceipt,
	type ReceiptCheck,
	type ReceiptCheckArgs
} from './receipt.js';
export {
	E8S,
	formatIcp,
	moveOutFee,
	parseIcp,
	type Fees,
	type FindPaymentResult,
	type IncomingPayment,
	type OnProgress,
	type PendingSent,
	type Progress,
	type Quote,
	type ReceivedPayment,
	type SendResult,
	type StepId
} from './types.js';
export type { CacheStore, OrderId } from './wallet.js';
export type {
	ClaimScanRequest,
	ClaimScanResponse,
	ClaimScanWorker,
	ProverRequest,
	ProverResponse,
	ProverWorker,
	WorkerLike
} from './worker-protocol.js';
