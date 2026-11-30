/* tslint:disable */
/* eslint-disable */
export const memory: WebAssembly.Memory;
export const assert_pk_matches_vk: (a: number, b: number, c: number, d: number) => [number, number, number];
export const field_from_seed: (a: number, b: number) => [number, number, number, number];
export const note_commitment_hex: (a: bigint, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number, number];
export const note_nullifier_hex: (a: number, b: number, c: number, d: number) => [number, number, number, number];
export const pir_decrypt: (a: number, b: number, c: number, d: number) => [number, number, number, number];
export const pir_keygen: () => [number, number];
export const pir_selectors: (a: number, b: number, c: number, d: number) => [number, number, number, number];
export const prove_deposit: (a: number, b: number, c: bigint, d: number, e: number, f: number, g: number, h: number, i: number) => [number, number, number, number];
export const prove_transfer: (a: number, b: number, c: number, d: number) => [number, number, number, number];
export const random_field: () => [number, number];
export const shielded_address: (a: number, b: number) => [number, number, number, number];
export const spike_transfer_prove: () => [number, number];
export const tree_root: (a: number, b: number) => [number, number, number, number];
export const tree_root_from: (a: number, b: number, c: number, d: number) => [number, number, number, number];
export const __wbindgen_exn_store: (a: number) => void;
export const __externref_table_alloc: () => number;
export const __wbindgen_externrefs: WebAssembly.Table;
export const __wbindgen_malloc: (a: number, b: number) => number;
export const __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
export const __externref_table_dealloc: (a: number) => void;
export const __wbindgen_free: (a: number, b: number, c: number) => void;
export const __wbindgen_start: () => void;
