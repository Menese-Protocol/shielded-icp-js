// Checking a payment receipt: anonymous reads, no keys, no open engine.
//
//   const ok = await verifyReceipt({ receipt });                // the live ledger (mainnet)
//   const ok = await verifyReceipt({ receipt, network });       // another network
//
// `receipt` is what engine.receipt({ reference }) returned (the object, or its JSON text). The check
// reads the payment's note from the ledger's public log and the recipient's private address from
// the directory, both anonymously, and recomputes the note's commitment from the receipt: it is
// true only if the amount, the recipient, the order id and the log position are all exactly what
// was paid.
import { compileWasm, type WasmLocation, type ZkNetwork } from './engine.js';
import { anonymousActorsAt } from './ic.js';
import { mainnet } from './mainnet.js';
import { checkReceipt as checkWith, type Receipt, type ReceiptCheck } from './receipt-core.js';
import initProver, * as prover from './wasm/prover/pool_prover_wasm.js';

export type { ReceiptCheck } from './receipt-core.js';

export interface ReceiptCheckArgs {
	receipt: Receipt | string;
	network?: Pick<ZkNetwork, 'host' | 'zkLedger' | 'directory'>;
	/// The prover's wasm (only its pure functions are used); default: next to the package's glue code.
	proverWasm?: WasmLocation;
}

/// Check a receipt and say why when it fails. Throws only when the network cannot be reached.
export const checkReceipt = async ({
	receipt,
	network = mainnet({ keysBase: '' }),
	proverWasm
}: ReceiptCheckArgs): Promise<ReceiptCheck> => {
	let parsed: unknown = receipt;
	if (typeof receipt === 'string') {
		try {
			parsed = JSON.parse(receipt);
		} catch {
			return { valid: false, reason: 'not a receipt (not JSON)', payment: null };
		}
	}
	const module = await compileWasm(
		proverWasm ?? new URL('./wasm/prover/pool_prover_wasm_bg.wasm', import.meta.url)
	);
	await initProver({ module_or_path: module });
	const actors = await anonymousActorsAt(network);
	return await checkWith(parsed, { actors, wasm: prover, ledgerId: network.zkLedger });
};

/// true when the receipt is exactly one real payment on this network's ledger.
export const verifyReceipt = async (args: ReceiptCheckArgs): Promise<boolean> =>
	(await checkReceipt(args)).valid;
