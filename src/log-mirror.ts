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
// Every chunk is sealed with the account's cache key (wallet.ts sealCacheRecord) and names the ledger
// and the page it holds; the stored copy is checked against the chain before it is used, and anything
// that does not match is discarded for a read from the first page. A proof built on a wrong copy fails
// closed (the ledger refuses an anchor it never had), so a wrong copy can cost a read, never value.
import nacl from 'tweetnacl';
import { BLOCKS_PER_PAGE, CANISTERS, HOST } from './config.js';
import { anonymousLedger } from './ic.js';
import type { PoolActor } from './pool-interface.js';
import {
	openCacheRecord,
	readNotes,
	sealCacheRecord,
	type CacheAccount,
	type CacheStore,
	type LogRecord
} from './wallet.js';

const PREFIX = 'picp-log/v1';
const RECENT_PAGES = 4;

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
	pages: number;
}

const isStrings = (v: unknown): v is string[] =>
	Array.isArray(v) && v.every((x) => typeof x === 'string');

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

const isHead = (v: unknown): v is Head => {
	const r = v as Partial<Head> | null;
	return (
		typeof r === 'object' &&
		r !== null &&
		r.canisterId === CANISTERS.zk_ledger &&
		r.host === HOST &&
		typeof r.pages === 'number' &&
		Number.isSafeInteger(r.pages) &&
		r.pages >= 0
	);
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
	/// Records [0, cursor) are known: their leaves and spent nullifiers are in memory.
	readonly cursor: number;
	/// Spent nullifiers of every record before the cursor.
	readonly spent: Set<string>;
	/// The first position each spent nullifier appears at (a transfer's output 1 carries both).
	readonly spentAt: Map<string, number>;
	/// Brings the mirror to the ledger's tip; returns the tip it reached.
	sync(): Promise<number>;
	/// Brings the mirror to the tip only when that does not mean reading the log from its first page
	/// (this session or the device already holds it); true when it did.
	catchUp(): Promise<boolean>;
	/// The commitment leaves, in position order, up to the cursor.
	leaves(): string[];
	/// The full record at a position before the cursor, from this session's reads or the device (a page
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
	ledger = anonymousLedger
}: {
	account: Partial<CacheAccount>;
	store: CacheStore | null;
	/// The actor the log is read with: anonymous by default (the log is public).
	ledger?: () => Promise<PoolActor>;
}): LogMirror => {
	const persist =
		store !== null && account.custody === 'ii-vetkey' && account.cacheKey?.length === 32
			? { store, tag: tagOf(account.cacheKey) }
			: null;
	const keyOf = (name: string): string => `${PREFIX}/${persist?.tag ?? ''}/${name}`;

	const canisterId = CANISTERS.zk_ledger;
	const leaves: string[] = [];
	const spent = new Set<string>();
	const spentAt = new Map<string, number>();
	// Full records this session holds in memory: with a device copy, only those past the stored pages
	// (at most one incomplete page); without one, every record read.
	const held = new Map<number, LogRecord>();
	// Full pages written to the device and checked against the chain.
	let stored = 0;
	// Full pages last read back from the device (a walk back over the log reads one page at a time).
	const recent = new Map<number, FullPage>();
	let loaded = false;
	let filling: Promise<unknown> | null = null;

	const take = (records: LogRecord[]): void => {
		for (const r of records) {
			if (r.position !== leaves.length) {
				throw new Error('note log read is not contiguous');
			}
			leaves.push(r.commitment);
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
		leaves.length = 0;
		spent.clear();
		spentAt.clear();
		held.clear();
		recent.clear();
		stored = 0;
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

	// The stored compact pages, as far as they open in order.
	const load = async (): Promise<CompactPage[]> => {
		const head = await read('head').catch(() => null);
		if (!isHead(head)) {
			return [];
		}
		const pages: CompactPage[] = [];
		for (let p = 0; p < head.pages; p++) {
			const c = compactPageOf({
				value: await read(`idx/${p}`).catch(() => null),
				page: p
			});
			if (c === null) {
				break;
			}
			pages.push(c);
		}
		return pages;
	};

	// Full pages complete in memory are written to the device (then dropped from memory), then the head.
	const flush = async (): Promise<void> => {
		if (persist === null) {
			return;
		}
		const complete = Math.floor(leaves.length / BLOCKS_PER_PAGE);
		const before = stored;
		try {
			for (let p = stored; p < complete; p++) {
				const records = Array.from({ length: BLOCKS_PER_PAGE }, (_, i) => {
					const r = held.get(p * BLOCKS_PER_PAGE + i);
					if (r === undefined) {
						throw new Error('a page to store is not held');
					}
					return r;
				});
				await write({
					name: `rec/${p}`,
					record: { canisterId, page: p, records } satisfies FullPage
				});
				await write({ name: `idx/${p}`, record: compactOf({ page: p, records }) });
				stored = p + 1;
			}
		} finally {
			if (stored > before) {
				await write({
					name: 'head',
					record: { canisterId, host: HOST, pages: stored } satisfies Head
				}).catch(() => undefined);
				for (let pos = before * BLOCKS_PER_PAGE; pos < stored * BLOCKS_PER_PAGE; pos++) {
					held.delete(pos);
				}
			}
		}
	};

	// `whole`: read from the first page when nothing is held; otherwise stop there (null).
	const fill = async (whole: boolean): Promise<number | null> => {
		const actor = await ledger();
		const total = Number((await actor.status()).log_length);
		if (!loaded) {
			loaded = true;
			const pages = await load();
			if (pages.length > 0) {
				// the last stored page is read again from the chain: the copy is used only if it matches
				const last = pages.length - 1;
				const from = last * BLOCKS_PER_PAGE;
				const fresh =
					total >= pages.length * BLOCKS_PER_PAGE
						? await readNotes({ ledger: actor }, { from, to: total })
						: [];
				const check = fresh.slice(0, BLOCKS_PER_PAGE);
				if (
					check.length === BLOCKS_PER_PAGE &&
					sameCompact({ a: compactOf({ page: last, records: check }), b: pages[last] })
				) {
					for (const page of pages) {
						page.commitments.forEach((cm, i) => {
							const position = page.page * BLOCKS_PER_PAGE + i;
							leaves.push(cm);
							for (const nf of page.nullifiers[i]) {
								spent.add(nf);
								if (!spentAt.has(nf)) {
									spentAt.set(nf, position);
								}
							}
						});
					}
					stored = pages.length;
					take(fresh.slice(BLOCKS_PER_PAGE));
					await flush().catch(() => undefined);
					return total;
				}
				// not this chain's log any more: start again, and say so on the device first
				reset();
				await write({
					name: 'head',
					record: { canisterId, host: HOST, pages: 0 } satisfies Head
				}).catch(() => undefined);
			}
		}
		if (total < leaves.length) {
			reset();
		}
		if (leaves.length === 0 && !whole) {
			return null;
		}
		if (total > leaves.length) {
			take(await readNotes({ ledger: actor }, { from: leaves.length, to: total }));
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
			return leaves.length;
		},
		spent,
		spentAt,
		sync,
		catchUp: async () => (await run(false)) !== null,
		leaves: () => leaves.slice(),
		blockAt: async (position) => {
			const r = held.get(position);
			if (r !== undefined || position >= stored * BLOCKS_PER_PAGE) {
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
			if (filling !== null || !loaded || from > leaves.length || to <= leaves.length) {
				return;
			}
			const next = records.filter((r) => r.position >= leaves.length);
			if (next.length === 0 || next[0].position !== leaves.length) {
				return;
			}
			take(next);
			await flush().catch(() => undefined);
		}
	};
};
