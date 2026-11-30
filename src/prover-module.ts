// The prover module as the client calls it.
//
// The pure functions (commitments, nullifiers, addresses, field derivation) run on the calling thread from
// the prover wasm itself. The two proving functions may run there too (Node, tests) or be routed to a
// Web Worker that holds the proving keys (the browser engine), so their result may be a promise.
import type * as Prover from './wasm/prover/pool_prover_wasm.js';

type Pure = Pick<
	typeof Prover,
	| 'assert_pk_matches_vk'
	| 'field_from_seed'
	| 'note_commitment_hex'
	| 'note_nullifier_hex'
	| 'pir_decrypt'
	| 'pir_keygen'
	| 'pir_selectors'
	| 'random_field'
	| 'shielded_address'
	| 'tree_root'
	| 'tree_root_from'
>;

export interface ProverModule extends Pure {
	prove_deposit(
		pkBytes: Uint8Array,
		v: bigint,
		pkHex: string,
		rhoHex: string,
		rcmHex: string
	): string | Promise<string>;
	prove_transfer(pkBytes: Uint8Array, witnessJson: string): string | Promise<string>;
}
