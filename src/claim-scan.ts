// Fast claim discovery.
//
// Finding claimable payments without a reference means trying the recipient's vetKey on every
// envelope. This runs that search in claim-scan-wasm (claim-scan-wasm/src/lib.rs: native-speed curve
// arithmetic, and an early reject that skips the expensive checks on envelopes that are not the
// recipient's, with the full check on every match) across one Web Worker per core.
//
//   const pool = await createScanPool({ vetKey, wasm, makeWorker });
//   const indices = await pool.scan(envelopes);   // envelopes: Uint8Array[] of 216 bytes each
//   pool.close();
//
// `wasm`: the compiled claim scanner (WebAssembly.Module) or its bytes; `makeWorker`: () => Worker
// running the package's claim-scan worker. The vetKey goes to the workers as bytes and never leaves
// the device.
import type { VetKey } from '@dfinity/vetkeys';
import type { EnvelopeScanner } from './claims.js';
import type { ClaimScanRequest, ClaimScanResponse, WorkerLike } from './worker-protocol.js';

export const ENVELOPE_LEN = 216;
// Envelopes per message: about four messages per worker (so the cores stay balanced), between 8 and
// 128 (a message costs well under one envelope's work).
const chunkFor = (n: number, workers: number): number =>
	Math.max(8, Math.min(128, Math.ceil(n / (workers * 4))));

export interface ScanPool extends EnvelopeScanner {
	workers: number;
	scan(
		envelopes: Uint8Array[],
		options?: { onChunk?: ((found: number[], done: number) => void) | null }
	): Promise<number[]>;
	close(): void;
}

export const createScanPool = async ({
	vetKey,
	wasm,
	makeWorker,
	workers = null
}: {
	vetKey: VetKey | Uint8Array;
	wasm: WebAssembly.Module | BufferSource;
	makeWorker: () => WorkerLike<ClaimScanRequest, ClaimScanResponse>;
	workers?: number | null;
}): Promise<ScanPool> => {
	const count = Math.max(
		1,
		Math.min(workers ?? (globalThis.navigator?.hardwareConcurrency || 4), 16)
	);
	const key = vetKey instanceof Uint8Array ? vetKey : vetKey.serialize();
	const pending = new Map<
		number,
		{ resolve: (found: number[]) => void; reject: (e: Error) => void }
	>();
	let nextId = 0;
	const pool: WorkerLike<ClaimScanRequest, ClaimScanResponse>[] = [];
	await Promise.all(
		Array.from(
			{ length: count },
			() =>
				new Promise<void>((resolve, reject) => {
					const worker = makeWorker();
					worker.onmessage = (event) => {
						const m = event.data;
						if (m.type === 'ready') {
							pool.push(worker);
							resolve();
							return;
						}
						const job = pending.get(m.id);
						if (job === undefined) {
							if (m.type === 'error') {
								reject(new Error(m.error));
							}
							return;
						}
						pending.delete(m.id);
						if (m.type === 'error') {
							job.reject(new Error(m.error));
						} else {
							job.resolve(m.found);
						}
					};
					worker.onerror = (e) => reject(e.error instanceof Error ? e.error : new Error(e.message));
					worker.postMessage({ type: 'init', wasm, vetKey: key });
				})
		)
	);

	const idle = [...pool];
	const waiting: ((w: WorkerLike<ClaimScanRequest, ClaimScanResponse>) => void)[] = [];
	const acquire = (): Promise<WorkerLike<ClaimScanRequest, ClaimScanResponse>> => {
		const w = idle.pop();
		return w === undefined ? new Promise((r) => waiting.push(r)) : Promise.resolve(w);
	};
	const release = (w: WorkerLike<ClaimScanRequest, ClaimScanResponse>): void => {
		const next = waiting.shift();
		if (next === undefined) {
			idle.push(w);
		} else {
			next(w);
		}
	};

	const scanChunk = async (envelopes: Uint8Array[], base: number): Promise<number[]> => {
		const buf = new Uint8Array(envelopes.length * ENVELOPE_LEN);
		envelopes.forEach((e, i) => {
			if (e.length !== ENVELOPE_LEN) {
				throw new Error(`envelope ${base + i} is ${e.length} bytes`);
			}
			buf.set(e, i * ENVELOPE_LEN);
		});
		const worker = await acquire();
		try {
			const id = nextId++;
			const found = await new Promise<number[]>((resolve, reject) => {
				pending.set(id, { resolve, reject });
				worker.postMessage({ type: 'scan', id, envelopes: buf.buffer }, [buf.buffer]);
			});
			return found.map((i) => base + i);
		} finally {
			release(worker);
		}
	};

	return {
		workers: count,
		/// Indices (into `envelopes`) of those that open with the vetKey, each fully verified, in
		/// ascending order. `onChunk(found, done)` fires as chunks finish, in completion order.
		scan: async (envelopes, { onChunk = null } = {}) => {
			let done = 0;
			const jobs: Promise<number[]>[] = [];
			const chunk = chunkFor(envelopes.length, count);
			for (let s = 0; s < envelopes.length; s += chunk) {
				const part = envelopes.slice(s, s + chunk);
				jobs.push(
					scanChunk(part, s).then((found) => {
						done += part.length;
						if (onChunk !== null) {
							onChunk(found, done);
						}
						return found;
					})
				);
			}
			return (await Promise.all(jobs)).flat().sort((a, b) => a - b);
		},
		close: () => {
			for (const w of pool) {
				w.terminate();
			}
		}
	};
};
