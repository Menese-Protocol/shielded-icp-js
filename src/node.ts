// The engine in Node: a shop's server running its own payment inbox with its own identity.
//
//   import { createNodeEngine, verifyReceipt } from '@menese/shielded-icp/node';
//   const engine = createNodeEngine({ network, identity, cacheDir: './private-cache', keysDir: './zk-keys' });
//   await engine.open();
//   engine.onPayment((p) => markOrderPaid(p.orderId, p.reference, p.amountE8s));
//   await engine.sync();
//
// It is the same PrivateEngine as in the browser. What a browser gives the engine (Web Workers,
// IndexedDB) is supplied here: worker threads running the same worker modules, wasm read from disk,
// and the encrypted note cache kept in files under `cacheDir` (what is stored is already sealed with
// a key derived from the account's vetKey, exactly as in IndexedDB). `keysDir` is the proving keys'
// folder; it is needed only for actions that make proofs (claiming, paying, moving out).
import type { Identity } from '@icp-sdk/core/agent';
import { createHash, randomBytes } from 'node:crypto';
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { Worker as ThreadWorker } from 'node:worker_threads';
import { PrivateEngine, type ZkNetwork } from './engine.js';
import type { ReceiptCheck } from './receipt-core.js';
import { checkReceipt as checkWith, type ReceiptCheckArgs } from './receipt.js';
import type { CacheStore } from './wallet.js';
import type {
	ClaimScanRequest,
	ClaimScanResponse,
	ClaimScanWorker,
	ProverRequest,
	ProverResponse,
	ProverWorker,
	WorkerLike
} from './worker-protocol.js';

const here = (path: string): URL => new URL(path, import.meta.url);

/// A Web-Worker-shaped object around a worker thread running `moduleUrl`.
class ThreadAsWorker<Request, Response> implements WorkerLike<Request, Response> {
	onmessage: ((event: { data: Response }) => void) | null = null;
	onerror: ((event: { error?: unknown; message: string }) => void) | null = null;
	private readonly thread: ThreadWorker;
	constructor(moduleUrl: URL) {
		this.thread = new ThreadWorker(here('./node-worker.js'), {
			workerData: { module: moduleUrl.href }
		});
		this.thread.on('message', (data: Response) => this.onmessage?.({ data }));
		this.thread.on('error', (error: Error) => this.onerror?.({ error, message: error.message }));
	}
	postMessage(message: Request, transfer?: Transferable[]): void {
		this.thread.postMessage(message, transfer as Parameters<ThreadWorker['postMessage']>[1]);
	}
	terminate(): void {
		void this.thread.terminate();
	}
}

export const nodeProverWorker = (): ProverWorker =>
	new ThreadAsWorker<ProverRequest, ProverResponse>(here('./prover.worker.js'));
export const nodeScanWorker = (): ClaimScanWorker =>
	new ThreadAsWorker<ClaimScanRequest, ClaimScanResponse>(here('./claim-scan.worker.js'));

export const readProverWasm = (): Promise<Buffer> =>
	readFile(here('./wasm/prover/pool_prover_wasm_bg.wasm'));
export const readScanWasm = (): Promise<Buffer> =>
	readFile(here('./wasm/claim-scan/claim_scan_wasm_bg.wasm'));

/// A { get, set, delete } store of byte values in files under `dir` (one file per key).
export const fileStore = (dir: string): CacheStore => {
	const path = (key: string): string =>
		join(dir, createHash('sha256').update(String(key)).digest('hex').slice(0, 32));
	return {
		get: async (key) => {
			try {
				return new Uint8Array(await readFile(path(key)));
			} catch {
				return undefined;
			}
		},
		set: async (key, value) => {
			await mkdir(dir, { recursive: true });
			// a name of its own for each write: two writes of the same key can overlap (two syncs at once)
			const tmp = `${path(key)}.${process.pid}.${randomBytes(8).toString('hex')}.tmp`;
			await writeFile(tmp, value);
			await rename(tmp, path(key)); // a crash mid-write leaves the previous cache, never half of one
		},
		delete: async (key) => {
			await rm(path(key), { force: true });
		}
	};
};

/// fetch() for the proving keys from a local folder: `<keysBase>/<name>` is read as `<dir>/<name>`.
export const folderFetch =
	(dir: string): typeof fetch =>
	async (input) => {
		const text =
			input instanceof URL ? input.pathname : typeof input === 'string' ? input : input.url;
		const name = text.split('/').pop() ?? '';
		try {
			return new Response(await readFile(join(dir, name)));
		} catch {
			return new Response('not found', { status: 404 });
		}
	};

/// A PrivateEngine for Node. `cacheDir`: where the encrypted note cache lives (omit to keep nothing on
/// disk: each start then scans the log from the account's birthday). `keysDir`: the proving keys'
/// folder (omit when keysBase is an http(s) URL the keys are served from).
export const createNodeEngine = ({
	network,
	identity,
	cacheDir,
	keysDir,
	scanWorkers
}: {
	network: ZkNetwork;
	identity: Identity;
	cacheDir?: string;
	keysDir?: string;
	scanWorkers?: number;
}): PrivateEngine =>
	new PrivateEngine({
		network,
		identity,
		workers: { prover: nodeProverWorker, claimScan: nodeScanWorker },
		// read from disk: Node's fetch() does not read file: URLs
		wasm: {
			prover: async () => new Uint8Array(await readProverWasm()),
			claimScan: async () => new Uint8Array(await readScanWasm())
		},
		store: cacheDir === undefined ? null : fileStore(cacheDir),
		keysetStore: null,
		fetchKeys: keysDir === undefined ? undefined : folderFetch(keysDir),
		scanWorkers
	});

/// verifyReceipt / checkReceipt (receipt.ts) with the wasm read from disk.
export const checkReceipt = async (args: ReceiptCheckArgs): Promise<ReceiptCheck> =>
	await checkWith({
		...args,
		proverWasm: args.proverWasm ?? new Uint8Array(await readProverWasm())
	});
export const verifyReceipt = async (args: ReceiptCheckArgs): Promise<boolean> =>
	(await checkReceipt(args)).valid;
