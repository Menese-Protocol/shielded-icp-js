// The messages between the engine and its two workers, and the part of a Worker the engine uses.
//
// A browser Web Worker satisfies WorkerLike as it is; in Node, node.ts wraps a worker thread.

export interface WorkerLike<Request, Response> {
	onmessage: ((event: { data: Response }) => void) | null;
	onerror: ((event: { error?: unknown; message: string }) => void) | null;
	postMessage(message: Request, transfer?: Transferable[]): void;
	terminate(): void;
}

/// The wasm a worker is started with: a compiled module (shared by the engine, compiled once), its
/// bytes, or undefined for the module's default location next to its glue code.
export type WasmSource = WebAssembly.Module | BufferSource;

// ---- prover worker ----

export type ProverRequest =
	| { type: 'init'; wasm?: WasmSource }
	| { type: 'keys'; transfer: ArrayBuffer; deposit: ArrayBuffer }
	| { type: 'prove_deposit'; id: number; args: [bigint, string, string, string] }
	| { type: 'prove_transfer'; id: number; args: [string] };

export type ProverResponse =
	| { type: 'ready' }
	| { type: 'keys-ready' }
	| { type: 'result'; id: number; out: string }
	| { type: 'error'; id?: number; error: string };

// ---- claim-scan worker ----

export type ClaimScanRequest =
	| { type: 'init'; wasm: WasmSource; vetKey: Uint8Array }
	| { type: 'scan'; id: number; envelopes: ArrayBuffer };

export type ClaimScanResponse =
	| { type: 'ready' }
	| { type: 'result'; id: number; found: number[] }
	| { type: 'error'; id: number; error: string };

export type ProverWorker = WorkerLike<ProverRequest, ProverResponse>;
export type ClaimScanWorker = WorkerLike<ClaimScanRequest, ClaimScanResponse>;

export const errorMessage = (error: unknown): string =>
	error instanceof Error ? error.message : String(error);
