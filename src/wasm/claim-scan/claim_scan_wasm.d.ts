/* tslint:disable */
/* eslint-disable */

/**
 * A recipient's scanner: the vetKey, checked once.
 */
export class Scanner {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * `vetkey`: the 48-byte compressed G1 point (@dfinity/vetkeys `VetKey.serialize()`).
     */
    constructor(vetkey: Uint8Array);
    /**
     * Full decryption of one envelope: the payload, or undefined.
     */
    open(envelope: Uint8Array): Uint8Array | undefined;
    /**
     * Indices of the envelopes that open, each fully verified. `envelopes` is a whole number of
     * 216-byte envelopes back to back.
     */
    scan(envelopes: Uint8Array): Uint32Array;
}

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_scanner_free: (a: number, b: number) => void;
    readonly scanner_new: (a: number, b: number) => [number, number, number];
    readonly scanner_open: (a: number, b: number, c: number) => [number, number];
    readonly scanner_scan: (a: number, b: number, c: number) => [number, number, number, number];
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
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
