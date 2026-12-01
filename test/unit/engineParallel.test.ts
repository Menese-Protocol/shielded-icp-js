// PrivateEngine's sync runs the payment search while the notes are read: the claim log is searched
// before the note read lands, only the rebuild waits for it; the note read uses the device's copy of
// the log and files the birthday without waiting; and a failed note read fails the sync with its own
// error, the search's failure left handled.
import { describe, expect, it, vi } from 'vitest';

const calls = vi.hoisted(() => ({
	order: [] as string[],
	syncWallet: null as null | { actors: unknown; opts: unknown },
	notes: null as null | { resolve: (v: unknown) => void; reject: (e: unknown) => void },
	findClaims: null as null | { from: number },
	findFails: false
}));

vi.mock('../../src/wallet.js', async (original) => ({
	...(await original<object>()),
	syncWallet: (actors: unknown, _wasm: unknown, _account: unknown, opts: unknown) => {
		calls.order.push('notes:start');
		calls.syncWallet = { actors, opts };
		return new Promise((resolve, reject) => {
			calls.notes = {
				resolve: (v) => {
					calls.order.push('notes:end');
					resolve(v);
				},
				reject
			};
		});
	},
	tokenBalance: async () => 3n
}));
vi.mock('../../src/claims.js', async (original) => ({
	...(await original<object>()),
	loadClaimsCache: async () => ({ cursor: 40, claims: [] }),
	findClaims: async (_vetKey: unknown, { from }: { from: number }) => {
		calls.order.push('claims:search');
		calls.findClaims = { from };
		if (calls.findFails) {
			throw new Error('the claim log did not answer');
		}
		return { opened: [], cursor: 47 };
	},
	rebuildClaims: async () => {
		calls.order.push('claims:rebuild');
		return [];
	}
}));

import { PrivateEngine } from '../../src/engine.js';
import { mainnet } from '../../src/mainnet.js';

const flush = () => new Promise((resolve) => setTimeout(resolve, 0));

const openEngine = () => {
	const engine = new PrivateEngine({
		network: mainnet({ keysBase: 'unused' }),
		identity: {} as never,
		workers: { prover: () => ({}) as never, claimScan: () => ({}) as never },
		store: null
	});
	const mirror = {
		cursor: 0,
		origin: 0,
		spent: new Set<string>(),
		spentAt: new Map<string, number>(),
		cover: async () => undefined,
		sync: async () => 0,
		catchUp: async () => true,
		tree: () => ({ start: null, leaves: [] }),
		leafAt: () => undefined,
		blockAt: async () => undefined,
		extend: async () => undefined
	};
	const inner = engine as unknown as Record<string, unknown>;
	inner.actors = { principal: 'p' };
	inner.account = { vetKey: {}, nk: 'nk' };
	inner.wasm = { note_nullifier_hex: () => 'nf' };
	inner.log = mirror;
	inner.scanPoolReady = Promise.resolve({ scan: async () => [] });
	return { engine, mirror };
};

const reset = () => {
	calls.order = [];
	calls.syncWallet = null;
	calls.notes = null;
	calls.findClaims = null;
	calls.findFails = false;
};

describe('PrivateEngine sync: the payment search runs while the notes are read', () => {
	it('searches the claim log before the note read lands; only the rebuild waits for it', async () => {
		reset();
		const { engine, mirror } = openEngine();
		const sync = engine.sync();
		await flush();

		expect(calls.order).toEqual(['notes:start', 'claims:search']);
		// from the device's record of an earlier session
		expect(calls.findClaims).toEqual({ from: 40 });
		// the note read uses the device's copy of the log and does not wait for the directory
		expect((calls.syncWallet?.actors as { log: unknown }).log).toBe(mirror);
		expect(calls.syncWallet?.opts).toMatchObject({ publishInBackground: true });

		calls.notes?.resolve({ notes: [], received: [], birthday: 0, cursor: 0 });
		const snapshot = await sync;
		expect(calls.order).toEqual(['notes:start', 'claims:search', 'notes:end', 'claims:rebuild']);
		expect(snapshot.publicE8s).toBe(3n);

		// the next sync starts from this session's place
		calls.order = [];
		const next = engine.sync();
		await flush();
		expect(calls.findClaims).toEqual({ from: 47 });
		calls.notes?.resolve({ notes: [], received: [], birthday: 0, cursor: 0 });
		await next;
	});

	it("a failed note read fails the sync with its own error; the search's failure is left handled", async () => {
		reset();
		calls.findFails = true;
		const unhandled: unknown[] = [];
		const onUnhandled = (e: unknown) => unhandled.push(e);
		process.on('unhandledRejection', onUnhandled);
		try {
			const { engine } = openEngine();
			const sync = engine.sync();
			await flush();
			calls.notes?.reject(new Error('the note log did not answer'));
			await expect(sync).rejects.toThrow('the note log did not answer');
			await new Promise((resolve) => setTimeout(resolve, 20));
			expect(unhandled).toEqual([]);
		} finally {
			process.off('unhandledRejection', onUnhandled);
		}
	});

	it('a failed search fails the sync after the note read', async () => {
		reset();
		calls.findFails = true;
		const { engine } = openEngine();
		const sync = engine.sync();
		await flush();
		calls.notes?.resolve({ notes: [], received: [], birthday: 0, cursor: 0 });
		await expect(sync).rejects.toThrow('the claim log did not answer');
	});
});
