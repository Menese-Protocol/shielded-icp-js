// PrivateEngine.sync runs one sync at a time: one asked for while another runs starts when that one
// ends (so it resumes the scans from where it left them), and a failed sync does not stop the next.
import { describe, expect, it } from 'vitest';
import { PrivateEngine } from '../../src/engine.js';
import { mainnet } from '../../src/mainnet.js';
import type { Snapshot } from '../../src/types.js';

const deferred = <T>() => {
	let resolve!: (value: T) => void;
	let reject!: (e: unknown) => void;
	const promise = new Promise<T>((res, rej) => {
		resolve = res;
		reject = rej;
	});
	return { promise, resolve, reject };
};

// The engine with its single sync replaced by one the test settles by hand.
const engineWithManualSync = () => {
	const engine = new PrivateEngine({
		network: mainnet({ keysBase: 'unused' }),
		identity: {} as never,
		workers: { prover: () => ({}) as never, claimScan: () => ({}) as never }
	});
	const runs: { n: number; done: ReturnType<typeof deferred<Snapshot>> }[] = [];
	let n = 0;
	(engine as unknown as { syncOnce: () => Promise<Snapshot> }).syncOnce = () => {
		const done = deferred<Snapshot>();
		runs.push({ n: ++n, done });
		return done.promise;
	};
	return { engine, runs };
};

const flush = () => new Promise((resolve) => setTimeout(resolve, 0));

describe('PrivateEngine.sync', () => {
	it('starts a sync asked for during another only when that one ends', async () => {
		const { engine, runs } = engineWithManualSync();

		const first = engine.sync();
		const second = engine.sync();
		await flush();

		expect(runs).toHaveLength(1);

		runs[0].done.resolve(engine.snapshot);
		await first;
		await flush();

		expect(runs).toHaveLength(2);

		runs[1].done.resolve(engine.snapshot);
		await expect(second).resolves.toBe(engine.snapshot);
	});

	it('runs the next sync after one that failed, and still reports the failure to its caller', async () => {
		const { engine, runs } = engineWithManualSync();

		const first = engine.sync();
		const second = engine.sync();
		await flush();
		runs[0].done.reject(new Error('the ledger did not answer'));

		await expect(first).rejects.toThrow('the ledger did not answer');
		await flush();

		expect(runs).toHaveLength(2);

		runs[1].done.resolve(engine.snapshot);
		await expect(second).resolves.toBe(engine.snapshot);
	});
});
