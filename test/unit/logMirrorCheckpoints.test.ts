// The device's copy of the note log started at a pool's tree checkpoint (log-mirror.ts): a new device
// reads from the page of the checkpoint for its birthday instead of from the first page; a checkpoint
// is used only when the root it gives with the leaves after it is the chain's; a lower position lowers
// the start, reading only the pages below it; a pool without checkpoints, a checkpoint that does not
// check, or a copy written before checkpoints all fall back to the whole log as before. And a spend is
// proven from the checkpoint and the leaves after it, at the notes' absolute positions.
import { beforeEach, describe, expect, it } from 'vitest';
import { blockSource } from '../../src/claims.js';
import { BLOCKS_PER_PAGE, CANISTERS, configureZk, HOST } from '../../src/config.js';
import { createLogMirror, type TreeStart } from '../../src/log-mirror.js';
import { mainnet } from '../../src/mainnet.js';
import type { PoolActor } from '../../src/pool-interface.js';
import { sealCacheRecord, spendTree, type CacheStore } from '../../src/wallet.js';

const P = BLOCKS_PER_PAGE;
const hex32 = (tag: string, n: number): string =>
	`${tag}${n.toString(16)}`.padEnd(64, '0').slice(0, 64);

// One block in the ledger's ICRC-3 shape; even positions carry two nullifiers.
const block = (position: number) => ({
	id: BigInt(position),
	block: {
		Map: [
			['note_position', { Nat: BigInt(position) }],
			['commitment', { Blob: Uint8Array.from(Buffer.from(hex32('c', position), 'hex')) }],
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
			['note_root_after', { Blob: Uint8Array.from(Buffer.from(hex32('e', position), 'hex')) }]
		]
	}
});

// A ledger serving `length` blocks; records every read's start and the blocks it sends.
const ledger = (state: { length: number }) => {
	const sent = { blocks: 0, reads: [] as number[] };
	const actor = {
		status: async () => ({ log_length: BigInt(state.length) }),
		icrc3_get_blocks: async ([{ start, length }]: { start: bigint; length: bigint }[]) => {
			const from = Number(start);
			const to = Math.min(state.length, from + Number(length));
			sent.reads.push(from);
			sent.blocks += to - from;
			return {
				log_length: BigInt(state.length),
				blocks: Array.from({ length: to - from }, (_, i) => block(from + i)),
				archived_blocks: []
			};
		}
	} as unknown as PoolActor;
	return { actor, sent };
};

// A checkpoint for `n` notes: the frontier lanes name the note count they hold.
const startAt = (n: number, lane = (i: number) => `f${n}-${i}`): TreeStart => ({
	filled: Array.from({ length: 64 }, (_, i) => lane(i)),
	root: hex32('e', n - 1),
	next_index: n
});

// The pool keeps a checkpoint for each page from page 1 on (it upgraded on page 0), at the first
// commit on the page: note count k * P + offset. It answers the one at or below the page asked.
const pool = (
	state: { length: number },
	{ offset = 3, lane }: { offset?: number; lane?: (i: number) => string } = {}
) => {
	const asked: number[] = [];
	const checkpoint = async (page: number): Promise<TreeStart | null> => {
		asked.push(page);
		for (let k = page; k >= 1; k--) {
			if (k * P + offset <= state.length) {
				return startAt(k * P + offset, lane);
			}
		}
		return null;
	};
	return { checkpoint, asked };
};

// The tree's root as the prover computes it, modelled: the chain's root after the last leaf when the
// frontier is the honest one for its note count and the leaves are the chain's; any other input gives
// a root the chain never had.
const rootFrom = ({ start, leaves }: { start: TreeStart; leaves: string[] }): string => {
	const n = start.next_index;
	const honest =
		start.filled.every((f, i) => f === `f${n}-${i}`) &&
		leaves.every((l, i) => l === hex32('c', n + i));
	return honest ? hex32('e', n + leaves.length - 1) : 'dd'.repeat(32);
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
const account = { custody: 'ii-vetkey' as const, cacheKey: new Uint8Array(32).fill(7) };
const range = (from: number, to: number, tag = 'c') =>
	Array.from({ length: to - from }, (_, i) => hex32(tag, from + i));

describe('log mirror from a tree checkpoint', () => {
	beforeEach(() => {
		configureZk(mainnet({ keysBase: 'unused' }));
	});

	it("a new device reads from the page of its birthday's checkpoint, not from the first page", async () => {
		const state = { length: 6 * P + 100 };
		const l = ledger(state);
		const pl = pool(state);
		const m = createLogMirror({
			account,
			store: memoryStore().store,
			ledger: async () => l.actor,
			checkpoint: pl.checkpoint,
			rootFrom
		});
		await m.cover(5 * P + 40);

		expect(pl.asked).toEqual([5]);
		expect(l.sent.reads.every((r) => r % P === 0)).toBe(true);
		expect(Math.min(...l.sent.reads)).toBe(5 * P);
		expect(l.sent.blocks).toBe(P + 100);
		expect(m.origin).toBe(5 * P + 3);
		expect(m.cursor).toBe(6 * P + 100);
		expect(m.tree()).toEqual({ start: startAt(5 * P + 3), leaves: range(5 * P + 3, 6 * P + 100) });
		expect(m.leafAt(5 * P)).toBe(hex32('c', 5 * P));
		expect(m.leafAt(5 * P - 1)).toBeUndefined();
		expect(await m.blockAt(5 * P - 1)).toBeUndefined();
		expect(m.spent.has(hex32('a', 5 * P + 4))).toBe(true);
		expect(m.spent.has(hex32('a', 2 * P + 4))).toBe(false);
	});

	it("a birthday before its page's checkpoint takes the checkpoint of the page below", async () => {
		const state = { length: 6 * P };
		const l = ledger(state);
		const pl = pool(state);
		const m = createLogMirror({
			account,
			store: null,
			ledger: async () => l.actor,
			checkpoint: pl.checkpoint,
			rootFrom
		});
		await m.cover(5 * P + 1);

		expect(pl.asked).toEqual([5, 4]);
		expect(Math.min(...l.sent.reads)).toBe(4 * P);
		expect(m.origin).toBe(4 * P + 3);
		expect(m.tree().leaves).toEqual(range(4 * P + 3, 6 * P));
	});

	it('a checkpoint on a page boundary keeps the page before it, whose last block it is checked with', async () => {
		const state = { length: 5 * P };
		const l = ledger(state);
		const pl = pool(state, { offset: 0 });
		const m = createLogMirror({
			account,
			store: null,
			ledger: async () => l.actor,
			checkpoint: pl.checkpoint,
			rootFrom
		});
		// the tip is the checkpoint itself: no leaf after it, so the check is the block before it
		await m.cover(5 * P);

		expect(Math.min(...l.sent.reads)).toBe(4 * P);
		expect(m.origin).toBe(5 * P);
		expect(m.tree()).toEqual({ start: startAt(5 * P), leaves: [] });
	});

	it("a checkpoint whose root is not the chain's is not used: the whole log is read", async () => {
		const state = { length: 3 * P + 7 };
		const l = ledger(state);
		const pl = pool(state, { lane: (i) => (i === 5 ? 'wrong' : `f${2 * P + 3}-${i}`) });
		const m = createLogMirror({
			account,
			store: null,
			ledger: async () => l.actor,
			checkpoint: pl.checkpoint,
			rootFrom
		});
		await m.cover(2 * P + 50);

		expect(l.sent.reads).toContain(0);
		expect(m.origin).toBe(0);
		expect(m.tree()).toEqual({ start: null, leaves: range(0, 3 * P + 7) });
		expect(m.spent.has(hex32('a', 4))).toBe(true);
	});

	it('a pool that keeps no checkpoints, or no way to check one, reads the whole log', async () => {
		const state = { length: 2 * P + 9 };
		const refused = ledger(state);
		const old = createLogMirror({
			account,
			store: null,
			ledger: async () => refused.actor,
			checkpoint: async () => {
				throw new Error('the pool has no method note_tree_checkpoint');
			},
			rootFrom
		});
		await old.cover(2 * P);
		expect(refused.sent.blocks).toBe(2 * P + 9);
		expect(old.tree().start).toBeNull();

		const unchecked = ledger(state);
		const pl = pool(state);
		const blind = createLogMirror({
			account,
			store: null,
			ledger: async () => unchecked.actor,
			checkpoint: pl.checkpoint
		});
		await blind.cover(2 * P);
		expect(pl.asked).toEqual([]);
		expect(unchecked.sent.blocks).toBe(2 * P + 9);
		expect(blind.origin).toBe(0);
	});

	it('the next session reads only the last stored page and what follows, and keeps the start', async () => {
		const state = { length: 6 * P + 100 };
		const { store } = memoryStore();
		await createLogMirror({
			account,
			store,
			ledger: async () => ledger(state).actor,
			checkpoint: pool(state).checkpoint,
			rootFrom
		}).cover(5 * P + 40);

		state.length += 30;
		const l = ledger(state);
		const pl = pool(state);
		const warm = createLogMirror({
			account,
			store,
			ledger: async () => l.actor,
			checkpoint: pl.checkpoint,
			rootFrom
		});
		await warm.sync();

		expect(pl.asked).toEqual([]);
		expect(l.sent.blocks).toBe(P + 130);
		expect(warm.origin).toBe(5 * P + 3);
		expect(warm.tree().leaves).toEqual(range(5 * P + 3, 6 * P + 130));
		const b = await warm.blockAt(5 * P + 7);
		expect(b?.commitment).toBe(hex32('c', 5 * P + 7));
	});

	it('a stored start that no longer checks is discarded with the copy', async () => {
		const state = { length: 4 * P + 10 };
		const { store } = memoryStore();
		await createLogMirror({
			account,
			store,
			ledger: async () => ledger(state).actor,
			checkpoint: pool(state).checkpoint,
			rootFrom
		}).cover(3 * P + 20);

		const l = ledger(state);
		const m = createLogMirror({
			account,
			store,
			ledger: async () => l.actor,
			checkpoint: pool(state).checkpoint,
			rootFrom: () => 'dd'.repeat(32)
		});
		await m.sync();

		expect(l.sent.reads).toContain(0);
		expect(m.tree()).toEqual({ start: null, leaves: range(0, 4 * P + 10) });
	});

	it('a lower position reads only the pages below the start, and the device keeps them', async () => {
		const state = { length: 6 * P + 100 };
		const { store } = memoryStore();
		const l = ledger(state);
		const pl = pool(state);
		const m = createLogMirror({
			account,
			store,
			ledger: async () => l.actor,
			checkpoint: pl.checkpoint,
			rootFrom
		});
		await m.cover(5 * P + 40);
		const before = l.sent.blocks;

		await m.cover(2 * P + 10);
		expect(pl.asked).toEqual([5, 2]);
		// pages 2, 3 and 4, and nothing else: the tip had not moved
		expect(l.sent.blocks - before).toBe(3 * P);
		expect(m.origin).toBe(2 * P + 3);
		expect(m.tree().leaves).toEqual(range(2 * P + 3, 6 * P + 100));
		expect(m.spent.has(hex32('a', 2 * P + 4))).toBe(true);
		expect(m.spentAt.get(hex32('b', 2 * P + 4))).toBe(2 * P + 4);

		const next = ledger(state);
		const warm = createLogMirror({
			account,
			store,
			ledger: async () => next.actor,
			checkpoint: pool(state).checkpoint,
			rootFrom
		});
		await warm.sync();
		expect(next.sent.blocks).toBe(P + 100);
		expect(warm.origin).toBe(2 * P + 3);
		expect((await warm.blockAt(2 * P + 7))?.commitment).toBe(hex32('c', 2 * P + 7));
		expect((await warm.blockAt(4 * P + 511))?.commitment).toBe(hex32('c', 4 * P + 511));

		await warm.cover(0);
		expect(warm.tree()).toEqual({ start: null, leaves: range(0, 6 * P + 100) });
		expect(warm.spent.has(hex32('a', 4))).toBe(true);
	});

	it('without a device copy, a lower position is held in memory the same way', async () => {
		const state = { length: 4 * P + 5 };
		const l = ledger(state);
		const m = createLogMirror({
			account,
			store: null,
			ledger: async () => l.actor,
			checkpoint: pool(state).checkpoint,
			rootFrom
		});
		await m.cover(3 * P + 50);
		await m.cover(P + 4);
		expect(m.origin).toBe(P + 3);
		expect(m.tree().leaves).toEqual(range(P + 3, 4 * P + 5));
		expect((await m.blockAt(P + 1))?.commitment).toBe(hex32('c', P + 1));
		expect(l.sent.blocks).toBe(4 * P + 5 - P);
	});

	it('a copy written before checkpoints (no start in its head) is still used', async () => {
		const state = { length: 3 * P + 10 };
		const { store, data } = memoryStore();
		await createLogMirror({ account, store, ledger: async () => ledger(state).actor }).sync();
		const [headKey] = [...data.keys()].filter((k) => k.endsWith('/head'));
		const old = sealCacheRecord({
			account,
			record: { canisterId: CANISTERS.zk_ledger, host: HOST, pages: 3 }
		});
		expect(old).not.toBeNull();
		data.set(headKey, old as Uint8Array);

		const l = ledger(state);
		const m = createLogMirror({
			account,
			store,
			ledger: async () => l.actor,
			checkpoint: pool(state).checkpoint,
			rootFrom
		});
		await m.cover(2 * P + 9);
		expect(l.sent.blocks).toBe(P + 10);
		expect(m.origin).toBe(0);
		expect(m.tree().leaves.length).toBe(3 * P + 10);
	});

	it('a spend is proven from the checkpoint at absolute positions; a note below it lowers the copy to the first page', async () => {
		const state = { length: 6 * P + 100 };
		const l = ledger(state);
		const pl = pool(state);
		const log = createLogMirror({
			account,
			store: null,
			ledger: async () => l.actor,
			checkpoint: pl.checkpoint,
			rootFrom
		});
		await log.cover(5 * P + 40);
		const actors = { ledger: l.actor, log };

		const t = await spendTree({
			actors,
			commitments: [hex32('c', 5 * P + 50), hex32('c', 6 * P + 1)]
		});
		expect(t.start).toEqual(startAt(5 * P + 3));
		expect(t.positions).toEqual([5 * P + 50, 6 * P + 1]);
		expect(t.leaves[t.positions[0] - t.start!.next_index]).toBe(hex32('c', 5 * P + 50));

		const asked = pl.asked.length;
		const older = await spendTree({
			actors,
			commitments: [hex32('c', 100), hex32('c', 6 * P + 1)]
		});
		// lowered to the first page, never to the older note's page
		expect(pl.asked.length).toBe(asked);
		expect(older.start).toBeNull();
		expect(older.positions).toEqual([100, 6 * P + 1]);
		expect(older.leaves[100]).toBe(hex32('c', 100));

		await expect(spendTree({ actors, commitments: [hex32('d', 1)] })).rejects.toThrow(
			'input note not found in public log'
		);
	});

	it("a payment's block below the copy's start lowers the copy to the first page, never to the block's page", async () => {
		const state = { length: 6 * P + 100 };
		const l = ledger(state);
		const pl = pool(state);
		const log = createLogMirror({
			account,
			store: null,
			ledger: async () => l.actor,
			checkpoint: pl.checkpoint,
			rootFrom
		});
		await log.cover(5 * P + 40);
		const asked = pl.asked.length;
		const blockAt = await blockSource({ log });

		expect((await blockAt(5 * P + 9))?.commitment).toBe(hex32('c', 5 * P + 9));
		expect(log.origin).toBe(5 * P + 3);

		expect((await blockAt(3 * P + 9))?.commitment).toBe(hex32('c', 3 * P + 9));
		expect(pl.asked.length).toBe(asked);
		expect(log.origin).toBe(0);
		expect(log.spent.has(hex32('a', 3 * P + 10))).toBe(true);
	});
});
