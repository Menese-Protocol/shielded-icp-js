// A return visit's balance: the payment search reads its pages several at once, at fixed places, from
// where this device got to (claims.ts findClaims); the notes saved at the last sync can be read with no
// network call to show meanwhile (wallet.ts peekCache, engine lastSeen); and filing the birthday does
// not hold the balance back (syncWallet publishInBackground).
import nacl from 'tweetnacl';
import { beforeEach, describe, expect, it, vi } from 'vitest';

// An envelope "opens" for the key when its first byte is 1; the payload follows it.
vi.mock('@dfinity/vetkeys', async (original) => ({
	...(await original<object>()),
	IbeCiphertext: {
		deserialize: (e: Uint8Array) => ({
			decrypt: () => {
				if (e[0] !== 1) {
					throw new Error('not addressed to this key');
				}
				return e.slice(1, 81);
			}
		})
	}
}));
const anon = vi.hoisted(() => ({ current: null as unknown }));
vi.mock('../../src/ic.js', async (original) => ({
	...(await original<object>()),
	anonymousLedger: async () => anon.current
}));

import { CLAIM_READS_AT_ONCE, encodePayload, findClaims } from '../../src/claims.js';
import { configureZk } from '../../src/config.js';
import { PrivateEngine } from '../../src/engine.js';
import { mainnet } from '../../src/mainnet.js';
import type { PoolActor } from '../../src/pool-interface.js';
import { peekCache, saveCache, syncWallet, type CacheStore } from '../../src/wallet.js';

const hex32 = (n: number): string => n.toString(16).padStart(64, '0');
const mine = (i: number): boolean => i % 5 === 0;

const claimLog = (length: number) => {
	const envelopes = Array.from({ length }, (_, i) => {
		const e = new Uint8Array(216);
		if (mine(i)) {
			e[0] = 1;
			e.set(
				encodePayload({
					part: 0,
					parts: 1,
					v: BigInt(i + 1),
					rcm: hex32(i),
					otkNk: hex32(1000 + i)
				}),
				1
			);
		} else {
			e[0] = 2;
			e[1] = i % 256;
		}
		return e;
	});
	const seen = { reads: [] as { start: number; count: number }[], inFlight: 0, most: 0 };
	const actor = {
		claim_status: async () => ({ total: BigInt(envelopes.length), envelope_len: 216n }),
		claim_envelopes: async (start: bigint, count: bigint) => {
			seen.inFlight++;
			seen.most = Math.max(seen.most, seen.inFlight);
			await new Promise((r) => setTimeout(r, 5));
			seen.inFlight--;
			const s = Number(start);
			seen.reads.push({ start: s, count: Number(count) });
			const records = envelopes
				.slice(s, Math.min(envelopes.length, s + Number(count)))
				.map((envelope, j) => ({
					envelope,
					time: BigInt(s + j),
					index: BigInt(s + j),
					note_position: BigInt(s + j)
				}));
			return { total: BigInt(envelopes.length), records };
		}
	};
	return { envelopes, seen, actor };
};
const vetKey = {} as never;

describe('the payment search', () => {
	it('finds every envelope addressed to the key, newest first, reading its pages several at once', async () => {
		const log = claimLog(47);
		anon.current = log.actor;
		const progress: number[] = [];
		const found = await findClaims(vetKey, {
			pageSize: 10,
			onProgress: (done, total) => {
				expect(total).toBe(47);
				progress.push(done);
			}
		});
		expect(found.opened.map((o) => Number(o.r.index))).toEqual([
			45, 40, 35, 30, 25, 20, 15, 10, 5, 0
		]);
		expect(found.opened.map((o) => o.p.v)).toEqual([
			46n,
			41n,
			36n,
			31n,
			26n,
			21n,
			16n,
			11n,
			6n,
			1n
		]);
		expect(log.seen.reads.map((r) => r.start).sort((a, b) => a - b)).toEqual([0, 10, 20, 30, 40]);
		// the last page is asked for only up to the end of the log
		expect(log.seen.reads.find((r) => r.start === 40)?.count).toBe(7);
		expect(log.seen.most).toBeGreaterThan(1);
		expect(progress.at(-1)).toBe(47);
		expect(found.cursor).toBe(47);
	});

	it('from where this device got to, reads at fixed places from that page on and returns only what is new', async () => {
		const log = claimLog(47);
		anon.current = log.actor;
		const found = await findClaims(vetKey, { pageSize: 10, from: 23 });
		expect(found.opened.map((o) => Number(o.r.index))).toEqual([45, 40, 35, 30, 25]);
		// page 20 is read whole: a read starting at 23 would name where this device got to
		expect(log.seen.reads.map((r) => r.start).sort((a, b) => a - b)).toEqual([20, 30, 40]);
		expect(found.cursor).toBe(47);
	});

	it('nothing new: no page is read', async () => {
		const log = claimLog(47);
		anon.current = log.actor;
		const none = await findClaims(vetKey, { pageSize: 10, from: 47 });
		expect(none).toEqual({ opened: [], cursor: 47 });
		expect(log.seen.reads).toEqual([]);
	});

	it(`never reads more than ${CLAIM_READS_AT_ONCE} pages at once`, async () => {
		const log = claimLog(500);
		anon.current = log.actor;
		const found = await findClaims(vetKey, { pageSize: 10 });
		expect(found.opened).toHaveLength(100);
		expect(log.seen.reads).toHaveLength(50);
		expect(log.seen.most).toBe(CLAIM_READS_AT_ONCE);
	});

	it('a scanner is given each page newest first, and only its picks are opened', async () => {
		const log = claimLog(30);
		anon.current = log.actor;
		const given: number[][] = [];
		const scanner = {
			scan: async (envelopes: Uint8Array[]) => {
				given.push(envelopes.map((e) => e[1]));
				return envelopes.flatMap((e, j) => (e[0] === 1 ? [j] : []));
			}
		};
		const found = await findClaims(vetKey, { pageSize: 10, scanner });
		expect(found.opened.map((o) => Number(o.r.index))).toEqual([25, 20, 15, 10, 5, 0]);
		expect(given).toHaveLength(3);
		expect(given.every((page) => page.length === 10)).toBe(true);
	});
});

const memoryStore = () => {
	const data = new Map<string, Uint8Array>();
	const store: CacheStore = {
		get: async (key) => data.get(key),
		set: async (key, value) => data.set(key, value),
		delete: async (key) => data.delete(key)
	};
	return { store, data };
};
const vetkeyAccount = () => {
	const kp = nacl.box.keyPair();
	return {
		custody: 'ii-vetkey' as const,
		cacheKey: nacl.randomBytes(32),
		birthdayKey: nacl.randomBytes(32),
		nk: 'nk',
		pk: 'pk',
		encSk: kp.secretKey
	};
};

// A note log of `length` blocks, none of them this account's.
const noteLedger = (length: number): PoolActor =>
	({
		status: async () => ({ log_length: BigInt(length) }),
		icrc3_get_blocks: async ([{ start, length: n }]: { start: bigint; length: bigint }[]) => {
			const s = Number(start);
			const blocks = Array.from(
				{ length: Math.max(0, Math.min(length, s + Number(n)) - s) },
				(_, i) => ({
					id: BigInt(s + i),
					block: {
						Map: [
							['note_position', { Nat: BigInt(s + i) }],
							['commitment', { Blob: nacl.hash(new Uint8Array([s + i])).slice(0, 32) }],
							['origin', { Text: 'transfer' }],
							['note_ciphertext', { Blob: nacl.randomBytes(120) }],
							['nullifiers', { Array: [] }],
							['note_root_after', { Blob: nacl.hash(new Uint8Array([s + i, 1])).slice(0, 32) }]
						]
					}
				})
			);
			return { log_length: BigInt(length), blocks, archived_blocks: [] };
		}
	}) as unknown as PoolActor;
const fakeWasm = {
	note_commitment_hex: () => 'none',
	note_nullifier_hex: () => 'none',
	field_from_seed: () => '00'.repeat(32)
};
const notes = [
	{ v: 5n, rho: 'r1', rcm: 'c1', cm: 'm1', position: 1 },
	{ v: 7n, rho: 'r2', rcm: 'c2', cm: 'm2', position: 2 }
];

describe('the last balance seen, and filing the birthday', () => {
	beforeEach(() => {
		configureZk(mainnet({ keysBase: 'unused' }));
	});

	it('the notes saved at the last sync are read with no network call', async () => {
		const { store } = memoryStore();
		const account = vetkeyAccount();
		await saveCache({ ledger: noteLedger(4) }, account, { notes, cursor: 4, birthday: 0 }, store);
		expect(await peekCache(account, store)).toEqual({ notes, cursor: 4 });
		// another key, or an account that keeps no cache, reads nothing
		expect(await peekCache(vetkeyAccount(), store)).toBeNull();
		expect(await peekCache({ ...account, custody: 'throwaway-memory' as never }, store)).toBeNull();
	});

	it('a record for another pool or host is not shown', async () => {
		const { store } = memoryStore();
		const account = vetkeyAccount();
		await saveCache({ ledger: noteLedger(4) }, account, { notes, cursor: 4, birthday: 0 }, store);
		configureZk({ ...mainnet({ keysBase: 'unused' }), zkLedger: 'aaaaa-aa' });
		expect(await peekCache(account, store)).toBeNull();
		configureZk({ ...mainnet({ keysBase: 'unused' }), host: 'https://elsewhere.example' });
		expect(await peekCache(account, store)).toBeNull();
		configureZk(mainnet({ keysBase: 'unused' }));
		expect(await peekCache(account, store)).toEqual({ notes, cursor: 4 });
	});

	it("the engine's last balance seen is the sum of those notes, and null before anything is saved", async () => {
		const { store } = memoryStore();
		const account = vetkeyAccount();
		const engine = new PrivateEngine({
			network: mainnet({ keysBase: 'unused' }),
			identity: {} as never,
			workers: { prover: () => ({}) as never, claimScan: () => ({}) as never },
			store
		});
		// before open there is no account
		expect(await engine.lastSeen()).toBeNull();
		(engine as unknown as { account: unknown }).account = account;
		expect(await engine.lastSeen()).toBeNull();
		await saveCache({ ledger: noteLedger(4) }, account, { notes, cursor: 4, birthday: 0 }, store);
		expect(await engine.lastSeen()).toBe(12n);
		// shown only: the snapshot stays as it is until a sync lands
		expect(engine.snapshot.privateE8s).toBe(0n);
	});

	it('the sync returns its notes while the birthday is still being filed, and files it', async () => {
		const filed: Uint8Array[] = [];
		const directory = {
			get_birthday: async () => [],
			set_birthday: (ct: Uint8Array) => {
				filed.push(ct);
				// the directory never answers
				return new Promise(() => undefined);
			}
		};
		const a = { ledger: noteLedger(6), directory } as never;
		const r = await syncWallet(a, fakeWasm, vetkeyAccount(), {
			birthdayRecovery: true,
			publishInBackground: true
		});
		expect(r.cursor).toBe(6);
		// returned before the filing reached the directory
		expect(filed).toHaveLength(0);
		await new Promise((res) => setTimeout(res, 50));
		// and it is still filed
		expect(filed).toHaveLength(1);

		// without it, the sync waits for the directory
		const waited = await Promise.race([
			syncWallet(a, fakeWasm, vetkeyAccount(), { birthdayRecovery: true }).then(() => 'returned'),
			new Promise((r) => setTimeout(() => r('still waiting'), 300))
		]);
		expect(waited).toBe('still waiting');
	});
});
