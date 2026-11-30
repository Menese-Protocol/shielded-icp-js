// Compile-time check (npm run check): a browser app passes its Web Workers to the engine as they are, the
// way the README shows with Vite's `?worker` imports. A Worker type the engine did not accept would fail
// here rather than in every app's own type check.
import type { Identity } from '@icp-sdk/core/agent';
import { createScanPool } from '../../src/claim-scan.js';
import { PrivateEngine, mainnet } from '../../src/index.js';

declare const identity: Identity;
declare const ProverWorker: new () => Worker;
declare const ClaimScanWorker: new () => Worker;

export const engine = new PrivateEngine({
	network: mainnet({ keysBase: '/zk-keys' }),
	identity,
	workers: { prover: () => new ProverWorker(), claimScan: () => new ClaimScanWorker() },
	wasm: { prover: '/prover.wasm', claimScan: '/claim-scan.wasm' }
});

export const pool = (wasm: WebAssembly.Module): ReturnType<typeof createScanPool> =>
	createScanPool({ vetKey: new Uint8Array(0), wasm, makeWorker: () => new ClaimScanWorker() });
