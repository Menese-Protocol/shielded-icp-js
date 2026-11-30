/* tslint:disable */
/* eslint-disable */

/**
 * The lineage check: the proving key's embedded vk must BYTE-match the vk the ledger was
 * configured with (compressed hex). Call once at load; refuse to prove if it fails.
 */
export function assert_pk_matches_vk(pk_bytes: Uint8Array, ledger_vk_hex: string): boolean;

/**
 * Reduce deterministic key material (for example a vetKey-derived 64-byte secret) into the
 * BLS12-381 scalar field used by the shielded account. The reduction is deterministic and the
 * raw seed never crosses the wasm boundary except for this call.
 */
export function field_from_seed(seed: Uint8Array): string;

/**
 * Note commitment cm = H(3, v, pk, rho, rcm).
 */
export function note_commitment_hex(v: bigint, pk_hex: string, rho_hex: string, rcm_hex: string): string;

/**
 * Nullifier nf = H(2, nk, rho).
 */
export function note_nullifier_hex(nk_hex: string, rho_hex: string): string;

/**
 * Decrypt the 256-ciphertext response into the 32-byte record (MSB-first bit order).
 */
export function pir_decrypt(secret_json: string, response_json: string): string;

/**
 * Fresh binary LWE secret key.
 */
export function pir_keygen(): string;

/**
 * One encrypted selector per record: Enc(1) at the target index, Enc(0) everywhere else.
 * Under LWE the two are computationally indistinguishable — the wire carries NO index.
 */
export function pir_selectors(secret_json: string, target_index: number, record_count: number): string;

/**
 * Prove knowledge of the opening of `cm` for public value `v`: the shield statement.
 */
export function prove_deposit(pk_bytes: Uint8Array, v: bigint, pk_hex: string, rho_hex: string, rcm_hex: string): string;

/**
 * Prove a 2-in/2-out private transfer. Conservation, ranges, membership, and nullifier
 * correctness are all enforced by the circuit; this only assembles the witness.
 */
export function prove_transfer(pk_bytes: Uint8Array, witness_json: string): string;

/**
 * A fresh uniformly-random scalar from browser entropy, in ledger wire form.
 */
export function random_field(): string;

/**
 * Shielded address pk = H(1, nk).
 */
export function shielded_address(nk_hex: string): string;

/**
 * End-to-end in-wasm bench: setup + prove + verify one honest transfer. JSON of stage timings.
 */
export function spike_transfer_prove(): string;

/**
 * Root of the note tree rebuilt from the PUBLIC commitment log.
 */
export function tree_root(leaves_json: string): string;

/**
 * Root of the note tree from a checkpoint (`start_json`: the pool's `note_tree_checkpoint`, or
 * `null` for the empty tree) and the leaves after it, in order. A client compares it with the
 * latest block's `note_root_after` before it trusts the checkpoint.
 */
export function tree_root_from(start_json: string, leaves_json: string): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly assert_pk_matches_vk: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly field_from_seed: (a: number, b: number) => [number, number, number, number];
    readonly note_commitment_hex: (a: bigint, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number, number];
    readonly note_nullifier_hex: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly pir_decrypt: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly pir_keygen: () => [number, number];
    readonly pir_selectors: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly prove_deposit: (a: number, b: number, c: bigint, d: number, e: number, f: number, g: number, h: number, i: number) => [number, number, number, number];
    readonly prove_transfer: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly random_field: () => [number, number];
    readonly shielded_address: (a: number, b: number) => [number, number, number, number];
    readonly spike_transfer_prove: () => [number, number];
    readonly tree_root: (a: number, b: number) => [number, number, number, number];
    readonly tree_root_from: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
