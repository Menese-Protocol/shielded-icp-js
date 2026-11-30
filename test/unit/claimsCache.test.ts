// The claim scan resumes from the device's sealed record of an earlier session (syncClaims): only
// envelopes added since are scanned, finds are kept with spent flags recomputed, and any record that
// does not match the chain, the ledger or the account is discarded for a full scan.
import { beforeEach, describe, expect, it, vi } from 'vitest';

const ledger = vi.hoisted(() => ({ envelopes: [] as Uint8Array[] }));

vi.mock('../../src/ic.js', async (original) => ({
	...(await original<object>()),
	anonymousLedger: async () => ({
		claim_status: async () => ({ total: BigInt(ledger.envelopes.length) }),
		claim_envelopes: async (start: bigint, count: bigint) => ({
			records: ledger.envelopes
				.slice(Number(start), Number(start + count))
				.map((envelope, i) => ({ index: start + BigInt(i), envelope }))
		})
	})
}));

import { syncClaims, type FoundClaim } from '../../src/claims.js';
import { configureZk } from '../../src/config.js';
import { mainnet } from '../../src/mainnet.js';
import type { CacheStore } from '../../src/wallet.js';

const envelope = (seed: number): Uint8Array => new Uint8Array(216).fill(seed % 251);

const memoryStore = () => {
	const data = new Map<string, Uint8Array>();
	const store: CacheStore = {
		get: async (key) => data.get(key),
		set: async (key, value) => data.set(key, value),
		delete: async (key) => data.delete(key)
	};
	return { store, data };
};

const account = (fill = 7) => ({
	custody: 'ii-vetkey' as const,
	cacheKey: new Uint8Array(32).fill(fill)
});

const claim: FoundClaim = {
	part: 1,
	parts: 2,
	v: 25_000_000n,
	rcm: 'rcm-1',
	otkNk: 'otk-1',
	position: 41,
	index: 3,
	time: 1_764_000_000_000_000_000n,
	note: { v: 25_000_000n, rho: 'rho-1', rcm: 'rcm-1', cm: 'cm-1' },
	nk: 'otk-1',
	nf: 'nf-1',
	spent: false
};

// A scan stub: what the scanner would find from `from` up to the log's end.
const scanner = (finds: (from: number) => FoundClaim[]) => {
	const calls: number[] = [];
	const scan = async (from: number) => {
		calls.push(from);
		return { claims: finds(from), cursor: ledger.envelopes.length };
	};
	return { scan, calls };
};

const run = (
	{
		store,
		known = null,
		spent = new Set<string>(),
		who = account()
	}: {
		store: CacheStore | null;
		known?: { cursor: number; claims: FoundClaim[] } | null;
		spent?: Set<string>;
		who?: ReturnType<typeof account> | { custody: 'ii-vetkey' };
	},
	scan: (from: number) => Promise<{ claims: FoundClaim[]; cursor: number }>
) => syncClaims({ account: who, store, known, spent, nullifierOf: (c) => c.nf ?? '', scan });

describe('syncClaims', () => {
	beforeEach(() => {
		configureZk(mainnet({ keysBase: 'unused' }));
		ledger.envelopes = Array.from({ length: 300 }, (_, i) => envelope(i));
	});

	it('scans every envelope on a new device, then only those added since in the next session', async () => {
		const { store } = memoryStore();
		const first = scanner((from) => (from === 0 ? [claim] : []));
		const cold = await run({ store }, first.scan);

		expect(first.calls).toEqual([0]);
		expect(cold.scanned).toBe(300);

		ledger.envelopes.push(...Array.from({ length: 50 }, (_, i) => envelope(300 + i)));

		const second = scanner(() => []);
		const warm = await run({ store }, second.scan);

		expect(second.calls).toEqual([300]);
		expect(warm.scanned).toBe(50);
		expect(warm.cursor).toBe(350);
		expect(warm.claims.map((c) => c.note.cm)).toEqual(['cm-1']);
	});

	it('keeps what it found exactly, and recomputes spent rather than trusting the device', async () => {
		const { store } = memoryStore();
		await run({ store }, scanner((from) => (from === 0 ? [claim] : [])).scan);

		const reloaded = await run({ store, spent: new Set(['nf-1']) }, scanner(() => []).scan);

		expect(reloaded.claims).toEqual([{ ...claim, spent: true }]);
	});

	it('within a session, resumes from its own place without reading the device', async () => {
		const { store } = memoryStore();
		const get = vi.spyOn(store, 'get');
		const { scan, calls } = scanner(() => []);

		await run({ store, known: { cursor: 280, claims: [claim] } }, scan);

		expect(calls).toEqual([280]);
		expect(get).not.toHaveBeenCalled();
	});

	it('scans from the first envelope when the log is shorter than the record (rewind)', async () => {
		const { store } = memoryStore();
		await run({ store }, scanner(() => []).scan);

		ledger.envelopes = ledger.envelopes.slice(0, 120);
		const { scan, calls } = scanner(() => []);
		await run({ store }, scan);

		expect(calls).toEqual([0]);
	});

	it('scans from the first envelope when another envelope sits below the cursor (another log)', async () => {
		const { store } = memoryStore();
		await run({ store }, scanner(() => []).scan);

		ledger.envelopes[299] = envelope(999);
		const { scan, calls } = scanner(() => []);
		await run({ store }, scan);

		expect(calls).toEqual([0]);
	});

	it('scans from the first envelope for a record another account sealed', async () => {
		const { store } = memoryStore();
		await run({ store, who: account(7) }, scanner(() => []).scan);

		const { scan, calls } = scanner(() => []);
		await run({ store, who: account(8) }, scan);

		expect(calls).toEqual([0]);
	});

	it('scans from the first envelope for a record of another ledger', async () => {
		const { store } = memoryStore();
		await run({ store }, scanner(() => []).scan);

		configureZk({ ...mainnet({ keysBase: 'unused' }), zkLedger: 'ryjl3-tyaaa-aaaaa-aaaba-cai' });
		const { scan, calls } = scanner(() => []);
		await run({ store }, scan);

		expect(calls).toEqual([0]);
	});

	it('scans from the first envelope when the record was altered', async () => {
		const { store, data } = memoryStore();
		await run({ store }, scanner(() => []).scan);

		const [key] = [...data.keys()];
		const sealed = data.get(key)!;
		sealed[40] ^= 0x01;
		const { scan, calls } = scanner(() => []);
		await run({ store }, scan);

		expect(calls).toEqual([0]);
	});

	it('writes nothing for an account that keeps no cache', async () => {
		const { store, data } = memoryStore();
		await run({ store, who: { custody: 'ii-vetkey' } }, scanner(() => [claim]).scan);

		expect(data.size).toBe(0);
	});

	it('still returns the scan when the device refuses the write', async () => {
		const store: CacheStore = {
			get: async () => undefined,
			set: async () => {
				throw new Error('quota exceeded');
			},
			delete: async () => undefined
		};

		const result = await run({ store }, scanner(() => [claim]).scan);

		expect(result.claims).toHaveLength(1);
		expect(result.cursor).toBe(300);
	});
});
