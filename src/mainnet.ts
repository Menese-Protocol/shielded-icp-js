// The live shielded ledger on Internet Computer mainnet.
import type { ZkNetwork } from './engine.js';

export const ICP_LEDGER = 'ryjl3-tyaaa-aaaaa-aaaba-cai';
export const SHIELDED_LEDGER = '3pwrb-oiaaa-aaaao-bbqba-cai';
export const SHIELDED_DIRECTORY = '3gv25-yaaaa-aaaao-bbqaq-cai';

/// The mainnet network. `keysBase` is where the proving keys are served (a path on the app's origin,
/// or an absolute URL); every key is checked against the ledger's certified verifying keys before use,
/// whoever serves it.
export const mainnet = ({ keysBase }: { keysBase: string }): ZkNetwork => ({
	host: 'https://icp-api.io',
	zkLedger: SHIELDED_LEDGER,
	token: ICP_LEDGER,
	directory: SHIELDED_DIRECTORY,
	vetkdMasterKey: 'key_1',
	keysBase,
	// never prove against a ledger whose verifying keys could still be swapped
	requireFrozenKeys: true
});
