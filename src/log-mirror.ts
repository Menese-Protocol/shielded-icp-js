// A sealed copy of the ledger's public note log, kept on the device.
//
// Three things read the whole log: the spent set (which notes are spent), the commitment leaves (the
// Merkle path of every proof), and the blocks behind a claimable payment (claims.ts). Each reads all of
// it on purpose: asking for one position tells whoever answers which note the client cares about. Read
// from the network, that is the whole log on every page load, growing with the ledger.
//
// The mirror reads it once and keeps it: full pages of BLOCKS_PER_PAGE records are written to the
// device as sealed chunks that never change (the log is append-only), and a later session reads from
// the network only the last stored page (to check the copy is still the chain's) and what follows it.
// The spent set and the leaves are kept in memory; a block is read back from the device only when it is
// needed. Nothing new is learned by whoever answers: every read is anonymous and starts at a page
// boundary, as the note scan's reads do.
//
// A pool that keeps tree checkpoints (`note_tree_checkpoint`) lets the mirror start part-way through
// the log instead of at its first page. Given a position the reads already show (the account's
// birthday, a reference lookup's first page), the mirror takes the pool's checkpoint whose tree holds
// at most that many notes, and holds the tree from it and every block from its page on. The checkpoint
// is used only once the root it gives with the leaves after it equals the root the chain's last block
// records; otherwise, or when the pool keeps no checkpoints, the mirror holds the whole log as before.
// A position below the start is reached only by lowering it, to a position the reads already show or
// to the first page.
//
// Every chunk is sealed with the account's cache key (wallet.ts sealCacheRecord) and names the ledger
// and the page it holds; the stored copy is checked against the chain before it is used, and anything
// that does not match is discarded for a fresh read. A proof built on a wrong copy fails closed (the
// ledger refuses an anchor it never had), so a wrong copy can cost a read, never value.
import nacl from 'tweetnacl';
import { BLOCKS_PER_PAGE, CANISTERS, HOST } from './config.js';
import { anonymousLedger, noteTreeCheckpoint, type TreeStart } from './ic.js';
import type { PoolActor } from './pool-interface.js';
import {
	openCacheRecord,
	readNotes,
	sealCacheRecord,
	type CacheAccount,
	type CacheStore,
	type LogRecord
} from './wallet.js';

export type { TreeStart };

const PREFIX = 'picp-log/v1';
const RECENT_PAGES = 4;
/// The tree's frontier: 16 levels of 4 lanes, level by level (the pool and the prover agree on it).
const TREE_LANES = 64;

/// The compact form of a page: what the spent set and the leaves need.
interface CompactPage {
	canisterId: string;
	page: number;
	commitments: string[];
	nullifiers: string[][];
	roots: (string | null)[];
}
interface FullPage {
	canisterId: string;
	page: number;
	records: LogRecord[];
}
interface Head {
	canisterId: string;
	host: string;
	/// stored pages: [origin, origin + pages)
	pages: number;
	/// the first stored page; absent in a copy written before checkpoints (page 0)
	origin?: number;
	/// the checkpoint the stored tree starts at; absent or null: the empty tree at position 0
	start?: TreeStart | null;
}

const isStrings = (v: unknown): v is string[] =>
	Array.isArray(v) && v.every((x) => typeof x === 'string');

/// The value as a pool's tree checkpoint, or null.
export const treeStartOf = (v: unknown): TreeStart | null => {
	if (typeof v !== 'object' || v === null) {
		return null;
	}
	const { filled, root, next_index } = v as Partial<TreeStart>;
	if (
		!isStrings(filled) ||
		filled.length !== TREE_LANES ||
		typeof root !== 'string' ||
		typeof next_index !== 'number' ||
		!Number.isSafeInteger(next_index) ||
		next_index <= 0
	) {
		return null;
	}
	return { filled: [...filled], root, next_index };
};

/// The page the mirror starts at for a checkpoint: the one holding the checkpoint's last note, so the
/// block whose root the checkpoint ends at is held, and the checkpoint can be checked with no note
/// after it.
const firstPageOf = (start: TreeStart | null): number =>
	start === null ? 0 : Math.floor((start.next_index - 1) / BLOCKS_PER_PAGE);

// The value as a stored compact page of this ledger at `page`, or null.
const compactPageOf = ({ value, page }: { value: unknown; page: number }): CompactPage | null => {
	const r = value as Partial<CompactPage> | null;
	const ok =
		typeof r === 'object' &&
		r !== null &&
		r.canisterId === CANISTERS.zk_ledger &&
		r.page === page &&
		isStrings(r.commitments) &&
		r.commitments.length === BLOCKS_PER_PAGE &&
		Array.isArray(r.nullifiers) &&
		r.nullifiers.length === BLOCKS_PER_PAGE &&
		r.nullifiers.every(isStrings) &&
		Array.isArray(r.roots) &&
		r.roots.length === BLOCKS_PER_PAGE &&
		r.roots.every((x) => x === null || typeof x === 'string');
	return ok ? (r as CompactPage) : null;
};

// The value as a stored full page of this ledger at `page`, or null.
const fullPageOf = ({ value, page }: { value: unknown; page: number }): FullPage | null => {
	const r = value as Partial<FullPage> | null;
	const ok =
		typeof r === 'object' &&
		r !== null &&
		r.canisterId === CANISTERS.zk_ledger &&
		r.page === page &&
		Array.isArray(r.records) &&
		r.records.length === BLOCKS_PER_PAGE &&
		r.records.every((x, i) => (x as LogRecord | null)?.position === page * BLOCKS_PER_PAGE + i);
	return ok ? (r as FullPage) : null;
};

// The value as this ledger's head, with its start, or null. A head whose first page is not its
// start's page is refused.
const headOf = (v: unknown): { pages: number; origin: number; start: TreeStart | null } | null => {
	const r = v as Partial<Head> | null;
	if (!(
		typeof r === 'object' &&
		r !== null &&
		r.canisterId === CANISTERS.zk_ledger &&
		r.host === HOST &&
		typeof r.pages === 'number' &&
		Number.isSafeInteger(r.pages) &&
		r.pages >= 0
	)) {
		return null;
	}
	const start = r.start === undefined || r.start === null ? null : treeStartOf(r.start);
	if (r.start !== undefined && r.start !== null && start === null) {
		return null;
	}
	const origin = r.origin ?? 0;
	return Number.isSafeInteger(origin) && origin === firstPageOf(start)
		? { pages: r.pages, origin, start }
		: null;
};

const compactOf = ({ page, records }: { page: number; records: LogRecord[] }): CompactPage => ({
	canisterId: CANISTERS.zk_ledger,
	page,
	commitments: records.map((r) => r.commitment),
	nullifiers: records.map((r) => r.nullifiers),
	roots: records.map((r) => r.noteRootAfter)
});

const sameCompact = ({ a, b }: { a: CompactPage; b: CompactPage }): boolean =>
	a.commitments.every((c, i) => c === b.commitments[i]) &&
	a.nullifiers.every((n, i) => n.join() === b.nullifiers[i].join()) &&
	a.roots.every((r, i) => r === b.roots[i]);

export interface LogMirror {
	/// Records [origin's page, cursor) are known: their spent nullifiers, and the tree from the start
	/// checkpoint to the cursor.
	readonly cursor: number;
	/// The first position the mirror holds for proofs and the spent set: the start checkpoint's note
	/// count, or 0. A position below it is reached with `cover`.
	readonly origin: number;
	/// Spent nullifiers of every record the mirror holds.
	readonly spent: Set<string>;
	/// The first position each spent nullifier appears at (a transfer's output 1 carries both).
	readonly spentAt: Map<string, number>;
	/// Brings the mirror to the ledger's tip; returns the tip it reached.
	sync(): Promise<number>;
	/// Brings the mirror to the tip only when that does not mean reading the log from its start (this
	/// session or the device already holds it); true when it did.
	catchUp(): Promise<boolean>;
	/// Makes the mirror hold every position from `position` on, lowering its start when needed, and
	/// brings it to the tip. `position` must be one the reads already show: the account's birthday, a
	/// reference lookup's first page, or 0 (the whole log).
	cover(position: number): Promise<void>;
	/// The tree a proof is made from: the checkpoint it starts at (null: the empty tree) and the
	/// commitment leaves after it, in position order, up to the cursor.
	tree(): { start: TreeStart | null; leaves: string[] };
	/// The commitment at a position the mirror holds, else undefined.
	leafAt(position: number): string | undefined;
	/// The full record at a position the mirror holds, from this session's reads or the device (a page
	/// at a time, the last few kept); undefined when neither holds it (the caller reads the log itself).
	blockAt(position: number): Promise<LogRecord | undefined>;
	/// Records read elsewhere over [from, to): taken in when they continue the mirror from its cursor.
	extend(log: { from: number; to: number; records: LogRecord[] }): Promise<void>;
}

/// The store keys of an account's mirror: an opaque tag from its cache key, so two accounts on one
/// device keep a copy each instead of overwriting each other's.
const tagOf = (cacheKey: Uint8Array): string => {
	const label = new TextEncoder().encode('picp-log-mirror/v1');
	const h = nacl.hash(new Uint8Array([...label, ...cacheKey]));
	return Array.from(h.subarray(0, 12), (b) => b.toString(16).padStart(2, '0')).join('');
};

export const createLogMirror = ({
	account,
	store,
	ledger = anonymousLedger,
	checkpoint = noteTreeCheckpoint,
	rootFrom = null
}: {
	account: Partial<CacheAccount>;
	store: CacheStore | null;
	/// The actor the log is read with: anonymous by default (the log is public).
	ledger?: () => Promise<PoolActor>;
	/// The pool's checkpoint at or below a page, or null (none yet, or a pool that keeps none).
	checkpoint?: (page: number) => Promise<TreeStart | null>;
	/// The root of the tree from a checkpoint and the leaves after it (the prover's tree_root_from).
	/// It is how a checkpoint is checked: without it, none is used.
	rootFrom?: ((tree: { start: TreeStart; leaves: string[] }) => string) | null;
}): LogMirror => {
	const persist =
		store !== null && account.custody === 'ii-vetkey' && account.cacheKey?.length === 32
			? { store, tag: tagOf(account.cacheKey) }
			: null;
	const keyOf = (name: string): string => `${PREFIX}/${persist?.tag ?? ''}/${name}`;

	const canisterId = CANISTERS.zk_ledger;
	// The first page held, and the checkpoint the tree starts at (null: the empty tree, page 0).
	let first = 0;
	let start: TreeStart | null = null;
	// Commitments of positions [first * BLOCKS_PER_PAGE, cursor).
	const leaves: string[] = [];
	const base = (): number => first * BLOCKS_PER_PAGE;
	const cursorOf = (): number => base() + leaves.length;
	const origin = (): number => start?.next_index ?? 0;
	// The root the chain records after the block before the cursor.
	let lastRoot: string | null = null;
	const spent = new Set<string>();
	const spentAt = new Map<string, number>();
	// Full records this session holds in memory: with a device copy, only those past the stored pages
	// (at most one incomplete page); without one, every record read.
	const held = new Map<number, LogRecord>();
	// Pages [first, storedEnd) are on the device and checked against the chain.
	let storedEnd = 0;
	// Full pages last read back from the device (a walk back over the log reads one page at a time).
	const recent = new Map<number, FullPage>();
	let loaded = false;
	let filling: Promise<unknown> | null = null;
	// The lowest position asked for with `cover`: where an empty mirror starts.
	let floor: number | null = null;

	const take = (records: LogRecord[]): void => {
		for (const r of records) {
			if (r.position !== cursorOf()) {
				throw new Error('note log read is not contiguous');
			}
			leaves.push(r.commitment);
			lastRoot = r.noteRootAfter;
			for (const nf of r.nullifiers) {
				spent.add(nf);
				if (!spentAt.has(nf)) {
					spentAt.set(nf, r.position);
				}
			}
			held.set(r.position, r);
		}
	};

	const reset = (): void => {
		first = 0;
		start = null;
		lastRoot = null;
		leaves.length = 0;
		spent.clear();
		spentAt.clear();
		held.clear();
		recent.clear();
		storedEnd = 0;
	};

	// A checkpoint is used only when the root it gives with the leaves after it is the chain's.
	const checks = (s: TreeStart): boolean => {
		if (
			rootFrom === null ||
			lastRoot === null ||
			s.next_index < base() ||
			s.next_index > cursorOf()
		) {
			return false;
		}
		try {
			return rootFrom({ start: s, leaves: leaves.slice(s.next_index - base()) }) === lastRoot;
		} catch {
			return false;
		}
	};

	// The pool's checkpoint whose tree holds at most `position` notes, or null. Each query names
	// `position`'s page or a page below a checkpoint the pool gave: nothing the reads do not show.
	const checkpointFor = async (position: number): Promise<TreeStart | null> => {
		if (rootFrom === null || position <= 0) {
			return null;
		}
		let page = Math.floor(position / BLOCKS_PER_PAGE);
		for (;;) {
			const c = treeStartOf(await checkpoint(page).catch(() => null));
			if (c === null || c.next_index <= position) {
				return c;
			}
			page = Math.floor(c.next_index / BLOCKS_PER_PAGE) - 1;
			if (page < 0) {
				return null;
			}
		}
	};

	const write = async ({ name, record }: { name: string; record: unknown }): Promise<void> => {
		if (persist === null) {
			return;
		}
		const sealed = sealCacheRecord({ account, record });
		if (sealed !== null) {
			await persist.store.set(keyOf(name), sealed);
		}
	};
	const read = async (name: string): Promise<unknown> =>
		persist === null
			? null
			: openCacheRecord({ account, stored: await persist.store.get(keyOf(name)) });

	const headRecord = (): Head => ({
		canisterId,
		host: HOST,
		pages: storedEnd - first,
		origin: first,
		start
	});
	const writeHead = async (): Promise<void> => {
		if (persist !== null && storedEnd > first) {
			await write({ name: 'head', record: headRecord() }).catch(() => undefined);
		}
	};

	// The stored copy: its start and its compact pages, as far as they open in order.
	const load = async (): Promise<{ start: TreeStart | null; pages: CompactPage[] }> => {
		const head = headOf(await read('head').catch(() => null));
		if (head === null) {
			return { start: null, pages: [] };
		}
		const pages: CompactPage[] = [];
		for (let p = head.origin; p < head.origin + head.pages; p++) {
			const c = compactPageOf({
				value: await read(`idx/${p}`).catch(() => null),
				page: p
			});
			if (c === null) {
				break;
			}
			pages.push(c);
		}
		return { start: head.start, pages };
	};

	const writePage = async ({ page, records }: { page: number; records: LogRecord[] }) => {
		await write({
			name: `rec/${page}`,
			record: { canisterId, page, records } satisfies FullPage
		});
		await write({ name: `idx/${page}`, record: compactOf({ page, records }) });
	};

	// Full pages complete in memory are written to the device (then dropped from memory), then the head.
	const flush = async (): Promise<void> => {
		if (persist === null) {
			return;
		}
		const complete = Math.floor(cursorOf() / BLOCKS_PER_PAGE);
		const before = storedEnd;
		try {
			for (let p = storedEnd; p < complete; p++) {
				const records = Array.from({ length: BLOCKS_PER_PAGE }, (_, i) => {
					const r = held.get(p * BLOCKS_PER_PAGE + i);
					if (r === undefined) {
						throw new Error('a page to store is not held');
					}
					return r;
				});
				await writePage({ page: p, records });
				storedEnd = p + 1;
			}
		} finally {
			if (storedEnd > before) {
				await writeHead();
				for (let pos = before * BLOCKS_PER_PAGE; pos < storedEnd * BLOCKS_PER_PAGE; pos++) {
					held.delete(pos);
				}
			}
		}
	};

	// Reads from the start of `page` to the tip, into an empty mirror.
	const readFrom = async ({
		actor,
		page,
		total
	}: {
		actor: PoolActor;
		page: number;
		total: number;
	}): Promise<void> => {
		first = page;
		storedEnd = page;
		take(await readNotes({ ledger: actor }, { from: page * BLOCKS_PER_PAGE, to: total }));
	};

	// Fills an empty mirror from the checkpoint for `position` (once checked), else from the first page.
	const begin = async ({
		actor,
		position,
		total
	}: {
		actor: PoolActor;
		position: number;
		total: number;
	}): Promise<void> => {
		const c = await checkpointFor(position);
		if (c !== null) {
			await readFrom({ actor, page: firstPageOf(c), total });
			if (checks(c)) {
				start = c;
				return;
			}
			reset();
		}
		await readFrom({ actor, page: 0, total });
	};

	// The records of pages [page, first), put before what the mirror holds (and on the device, when
	// the pages after them are there).
	const prepend = async ({ actor, page }: { actor: PoolActor; page: number }): Promise<void> => {
		if (page >= first) {
			return;
		}
		const from = page * BLOCKS_PER_PAGE;
		const records = await readNotes({ ledger: actor }, { from, to: base() });
		if (records.length !== base() - from || records.some((r, i) => r.position !== from + i)) {
			throw new Error('note log read is not contiguous');
		}
		// a nullifier in these records was first spent here, below everything held
		const seen = new Set<string>();
		for (const r of records) {
			for (const nf of r.nullifiers) {
				spent.add(nf);
				if (!seen.has(nf)) {
					seen.add(nf);
					spentAt.set(nf, r.position);
				}
			}
		}
		leaves.unshift(...records.map((r) => r.commitment));
		const onDevice = persist !== null && storedEnd > first;
		const oldFirst = first;
		first = page;
		if (!onDevice) {
			// held in memory, as every record of a mirror with nothing on the device
			for (const r of records) {
				held.set(r.position, r);
			}
			storedEnd = first;
			await flush().catch(() => undefined);
			return;
		}
		for (let p = page; p < oldFirst; p++) {
			const at = (p - page) * BLOCKS_PER_PAGE;
			await writePage({ page: p, records: records.slice(at, at + BLOCKS_PER_PAGE) });
		}
	};

	// Lowers the start so the mirror holds `position`: to the checkpoint for it (once checked), else to
	// the first page with the empty tree.
	const lower = async ({
		actor,
		position
	}: {
		actor: PoolActor;
		position: number;
	}): Promise<void> => {
		if (start === null || start.next_index <= position) {
			return;
		}
		const c = await checkpointFor(position);
		if (c !== null) {
			await prepend({ actor, page: firstPageOf(c) });
			if (checks(c)) {
				start = c;
				await writeHead();
				return;
			}
		}
		await prepend({ actor, page: 0 });
		start = null;
		await writeHead();
	};

	// `whole`: read when nothing is held (from the floor's checkpoint, else the first page); otherwise
	// stop there (null).
	const fill = async (whole: boolean): Promise<number | null> => {
		const actor = await ledger();
		const total = Number((await actor.status()).log_length);
		if (!loaded) {
			loaded = true;
			const copy = await load();
			const { pages } = copy;
			if (pages.length > 0) {
				// the last stored page is read again from the chain: the copy is used only if it matches,
				// and, when it starts at a checkpoint, only if that checkpoint still gives the chain's root
				const last = pages[pages.length - 1];
				const fresh =
					total >= (last.page + 1) * BLOCKS_PER_PAGE
						? await readNotes({ ledger: actor }, { from: last.page * BLOCKS_PER_PAGE, to: total })
						: [];
				const check = fresh.slice(0, BLOCKS_PER_PAGE);
				if (
					check.length === BLOCKS_PER_PAGE &&
					sameCompact({ a: compactOf({ page: last.page, records: check }), b: last })
				) {
					first = pages[0].page;
					for (const page of pages) {
						page.commitments.forEach((cm, i) => {
							const position = page.page * BLOCKS_PER_PAGE + i;
							leaves.push(cm);
							lastRoot = page.roots[i];
							for (const nf of page.nullifiers[i]) {
								spent.add(nf);
								if (!spentAt.has(nf)) {
									spentAt.set(nf, position);
								}
							}
						});
					}
					storedEnd = last.page + 1;
					take(fresh.slice(BLOCKS_PER_PAGE));
					if (copy.start === null || checks(copy.start)) {
						({ start } = copy);
						await flush().catch(() => undefined);
						if (floor !== null && floor < origin()) {
							await lower({ actor, position: floor });
						}
						return total;
					}
				}
				// not this chain's log any more: start again, and say so on the device first
				reset();
				await write({
					name: 'head',
					record: { canisterId, host: HOST, pages: 0 } satisfies Head
				}).catch(() => undefined);
			}
		}
		if (total < cursorOf()) {
			reset();
		}
		if (leaves.length === 0) {
			if (!whole) {
				return null;
			}
			await begin({ actor, position: floor ?? 0, total });
			await flush().catch(() => undefined);
			return total;
		}
		if (floor !== null && floor < origin()) {
			await lower({ actor, position: floor });
		}
		if (total > cursorOf()) {
			take(await readNotes({ ledger: actor }, { from: cursorOf(), to: total }));
			await flush().catch(() => undefined);
		}
		return total;
	};

	const run = async (whole: boolean): Promise<number | null> => {
		while (filling !== null) {
			await filling.catch(() => undefined);
		}
		const next = fill(whole);
		filling = next.finally(() => {
			filling = null;
		});
		return await next;
	};
	const sync = async (): Promise<number> => (await run(true)) ?? 0;

	return {
		get cursor() {
			return cursorOf();
		},
		get origin() {
			return origin();
		},
		spent,
		spentAt,
		sync,
		catchUp: async () => (await run(false)) !== null,
		cover: async (position) => {
			if (!Number.isSafeInteger(position) || position < 0) {
				throw new Error('a position to cover is a non-negative integer');
			}
			floor = floor === null ? position : Math.min(floor, position);
			await sync();
		},
		tree: () => ({
			start: start === null ? null : { ...start, filled: [...start.filled] },
			leaves: leaves.slice(origin() - base())
		}),
		leafAt: (position) =>
			position >= base() && position < cursorOf() ? leaves[position - base()] : undefined,
		blockAt: async (position) => {
			const r = held.get(position);
			if (r !== undefined || position < base() || position >= storedEnd * BLOCKS_PER_PAGE) {
				return r;
			}
			const p = Math.floor(position / BLOCKS_PER_PAGE);
			let page = recent.get(p);
			if (page === undefined) {
				page =
					fullPageOf({ value: await read(`rec/${p}`).catch(() => null), page: p }) ?? undefined;
				if (page === undefined) {
					return undefined;
				}
				recent.set(p, page);
				if (recent.size > RECENT_PAGES) {
					const [oldest] = recent.keys();
					recent.delete(oldest);
				}
			}
			return page.records[position - p * BLOCKS_PER_PAGE];
		},
		extend: async ({ from, to, records }) => {
			if (filling !== null || !loaded || from > cursorOf() || to <= cursorOf()) {
				return;
			}
			const next = records.filter((r) => r.position >= cursorOf());
			if (next.length === 0 || next[0].position !== cursorOf()) {
				return;
			}
			take(next);
			await flush().catch(() => undefined);
		}
	};
};
