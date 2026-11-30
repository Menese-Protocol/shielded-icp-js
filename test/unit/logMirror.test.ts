// The device's copy of the note log (log-mirror.ts): a new device reads every page once and stores
// the full ones; the next session reads only the last stored page (to check it) and what follows; a
// copy that is not the chain's, another ledger's, another account's or damaged is never used.
import { beforeEach, describe, expect, it } from 'vitest';
import { BLOCKS_PER_PAGE, configureZk } from '../../src/config.js';
import { createLogMirror } from '../../src/log-mirror.js';
import { mainnet } from '../../src/mainnet.js';
import type { PoolActor } from '../../src/pool-interface.js';
import type { CacheStore } from '../../src/wallet.js';

const hex32 = (tag: string, n: number): string =>
	`${tag}${n.toString(16)}`.padEnd(64, '0').slice(0, 64);

// One block in the ledger's ICRC-3 shape. A transfer's output 1 carries its two nullifiers.
const block = (position: number, fork = '') => ({
	id: BigInt(position),
	block: {
		Map: [
			['note_position', { Nat: BigInt(position) }],
			['commitment', { Blob: Uint8Array.from(Buffer.from(hex32(`c${fork}`, position), 'hex')) }],
			['origin', { Text: 'transfer' }],
			['note_ciphertext', { Blob: new Uint8Array([position % 256, 1, 2]) }],
			[
				'nullifiers',
				{
					Array:
						position % 2 === 0
							? [
									{ Blob: Uint8Array.from(Buffer.from(hex32('a', position), 'hex')) },
									{ Blob: Uint8Array.from(Buffer.from(hex32('b', position), 'hex')) }
								]
							: []
				}
			],
			[
				'note_root_after',
				{ Blob: Uint8Array.from(Buffer.from(hex32(`r${fork}`, position), 'hex')) }
			]
		]
	}
});

// A ledger serving `length` blocks; counts the blocks it sends.
const ledger = (state: { length: number; fork?: (position: number) => string }) => {
	const sent = { blocks: 0, reads: [] as number[] };
	const actor = {
		status: async () => ({ log_length: BigInt(state.length) }),
		icrc3_get_blocks: async ([{ start, length }]: { start: bigint; length: bigint }[]) => {
			const from = Number(start);
			const to = Math.min(state.length, from + Number(length));
			// answered on a later turn, as the network does: two reads can overlap
			await new Promise((resolve) => setTimeout(resolve, 2));
			sent.reads.push(from);
			sent.blocks += to - from;
			return {
				log_length: BigInt(state.length),
				blocks: Array.from({ length: to - from }, (_, i) =>
					block(from + i, state.fork?.(from + i) ?? '')
				),
				archived_blocks: []
			};
		}
	} as unknown as PoolActor;
	return { actor, sent };
};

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

const P = BLOCKS_PER_PAGE;

describe('log mirror', () => {
	beforeEach(() => {
		configureZk(mainnet({ keysBase: 'unused' }));
	});

	it('a new device reads every page; the next session reads only the last stored page and what follows', async () => {
		const state = { length: 5 * P + 100 };
		const { store } = memoryStore();

		const first = ledger(state);
		const cold = createLogMirror({ account: account(), store, ledger: async () => first.actor });
		await cold.sync();
		expect(first.sent.blocks).toBe(5 * P + 100);

		state.length += 30;
		const second = ledger(state);
		const warm = createLogMirror({ account: account(), store, ledger: async () => second.actor });
		await warm.sync();

		// the last full page again (the check), the incomplete page, and the 30 new blocks
		expect(second.sent.blocks).toBe(P + 130);
		expect(warm.cursor).toBe(5 * P + 130);
		expect(warm.tree()).toEqual({
			start: null,
			leaves: Array.from({ length: 5 * P + 130 }, (_, i) => hex32('c', i))
		});
		expect(warm.spent.has(hex32('a', 2 * P + 4))).toBe(true);
		expect(warm.spentAt.get(hex32('b', 2 * P + 4))).toBe(2 * P + 4);
		expect(warm.spent.has(hex32('a', 2 * P + 5))).toBe(false);
	});

	it('gives every block back, from the device for stored pages and from memory after them', async () => {
		const state = { length: 3 * P + 10 };
		const { store } = memoryStore();
		await createLogMirror({
			account: account(),
			store,
			ledger: async () => ledger(state).actor
		}).sync();

		const warm = createLogMirror({
			account: account(),
			store,
			ledger: async () => ledger(state).actor
		});
		await warm.sync();

		for (const position of [0, P - 1, P, 2 * P + 7, 3 * P + 9]) {
			const b = await warm.blockAt(position);
			expect(b?.position).toBe(position);
			expect(b?.commitment).toBe(hex32('c', position));
			expect(b?.ciphertext).toBe(Buffer.from([position % 256, 1, 2]).toString('hex'));
		}
		expect(await warm.blockAt(3 * P + 10)).toBeUndefined();
	});

	it('reads from the first page when the stored copy is not the chain any more', async () => {
		const state: { length: number; fork?: (position: number) => string } = { length: 3 * P };
		const { store } = memoryStore();
		await createLogMirror({
			account: account(),
			store,
			ledger: async () => ledger(state).actor
		}).sync();

		state.fork = (position) => (position >= P ? 'f' : '');
		const next = ledger(state);
		const mirror = createLogMirror({ account: account(), store, ledger: async () => next.actor });
		await mirror.sync();

		expect(next.sent.reads).toContain(0);
		expect(mirror.leafAt(2 * P)).toBe(hex32('cf', 2 * P));
	});

	it('reads from the first page when the log is shorter than the stored copy (rewind)', async () => {
		const state = { length: 4 * P };
		const { store } = memoryStore();
		await createLogMirror({
			account: account(),
			store,
			ledger: async () => ledger(state).actor
		}).sync();

		state.length = 2 * P + 3;
		const next = ledger(state);
		const mirror = createLogMirror({ account: account(), store, ledger: async () => next.actor });
		await mirror.sync();

		expect(mirror.cursor).toBe(2 * P + 3);
		expect(next.sent.blocks).toBe(2 * P + 3);
	});

	it("does not use another account's copy, another ledger's, or a damaged one", async () => {
		const state = { length: 2 * P + 1 };
		const { store, data } = memoryStore();
		await createLogMirror({
			account: account(7),
			store,
			ledger: async () => ledger(state).actor
		}).sync();

		const other = ledger(state);
		await createLogMirror({ account: account(8), store, ledger: async () => other.actor }).sync();
		expect(other.sent.blocks).toBe(2 * P + 1);

		configureZk({ ...mainnet({ keysBase: 'unused' }), zkLedger: 'ryjl3-tyaaa-aaaaa-aaaba-cai' });
		const elsewhere = ledger(state);
		await createLogMirror({
			account: account(7),
			store,
			ledger: async () => elsewhere.actor
		}).sync();
		expect(elsewhere.sent.blocks).toBe(2 * P + 1);

		configureZk(mainnet({ keysBase: 'unused' }));
		for (const [key, value] of data) {
			if (key.endsWith('/idx/1')) {
				value[40] ^= 1;
			}
		}
		const damaged = ledger(state);
		const mirror = createLogMirror({
			account: account(7),
			store,
			ledger: async () => damaged.actor
		});
		await mirror.sync();
		// page 0 still opens and is checked against the chain; page 1 is read again
		expect(damaged.sent.blocks).toBe(P + P + 1);
		expect(mirror.cursor).toBe(2 * P + 1);
	});

	it('keeps nothing on the device for an account without a cache key', async () => {
		const { store, data } = memoryStore();
		await createLogMirror({
			account: { custody: 'ii-vetkey' },
			store,
			ledger: async () => ledger({ length: P + 5 }).actor
		}).sync();

		expect(data.size).toBe(0);
	});

	it('catches up without reading from the first page only when it holds the log', async () => {
		const state = { length: 2 * P + 9 };
		const { store } = memoryStore();

		const cold = ledger(state);
		const fresh = createLogMirror({ account: account(), store, ledger: async () => cold.actor });
		expect(await fresh.catchUp()).toBe(false);
		expect(cold.sent.blocks).toBe(0);

		await fresh.sync();
		const warm = ledger(state);
		const returning = createLogMirror({
			account: account(),
			store,
			ledger: async () => warm.actor
		});
		expect(await returning.catchUp()).toBe(true);
		expect(warm.sent.blocks).toBe(P + 9);
	});

	it('takes in a range read elsewhere only where it continues the copy', async () => {
		const { store } = memoryStore();
		const state = { length: P + 20 };
		const mirror = createLogMirror({
			account: account(),
			store,
			ledger: async () => ledger(state).actor
		});
		expect(await mirror.catchUp()).toBe(false);

		const records = (from: number, to: number) =>
			Array.from({ length: to - from }, (_, i) => ({
				id: from + i,
				position: from + i,
				commitment: hex32('c', from + i),
				origin: 'transfer',
				ciphertext: '',
				nullifiers: [],
				noteRootAfter: null,
				time: null
			}));

		await mirror.extend({ from: P, to: P + 20, records: records(P, P + 20) });
		expect(mirror.cursor).toBe(0);

		// a range said to start at the cursor that does not: refused, nothing taken
		await mirror.extend({ from: 0, to: P + 20, records: records(5, P + 20) });
		expect(mirror.cursor).toBe(0);

		await mirror.extend({ from: 0, to: P + 20, records: records(0, P + 20) });
		expect(mirror.cursor).toBe(P + 20);
	});

	it('runs one read at a time: two syncs together read the log once', async () => {
		const state = { length: 3 * P };
		const l = ledger(state);
		const mirror = createLogMirror({
			account: account(),
			store: memoryStore().store,
			ledger: async () => l.actor
		});

		await Promise.all([mirror.sync(), mirror.sync()]);

		expect(l.sent.blocks).toBe(3 * P);
	});
});
