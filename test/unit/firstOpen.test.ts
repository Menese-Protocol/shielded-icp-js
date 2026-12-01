// A first open's balance: the X25519 of each note done by Web Crypto gives exactly tweetnacl's box key
// (x25519.ts), so envelopes open exactly as before (wallet.ts openEnvelopes); and the note search reads
// the device's copy of the log (log-mirror.ts), so the log is read once, not twice, with the same notes
// found.
import { webcrypto } from 'node:crypto';
import nacl from 'tweetnacl';
import { beforeEach, describe, expect, it } from 'vitest';
import { BLOCKS_PER_PAGE, configureZk } from '../../src/config.js';
import { createLogMirror, type LogMirror } from '../../src/log-mirror.js';
import { mainnet } from '../../src/mainnet.js';
import type { PoolActor } from '../../src/pool-interface.js';
import {
	openEnvelope,
	openEnvelopes,
	scanNotes,
	sealNote,
	type CacheStore
} from '../../src/wallet.js';
import { boxKeys } from '../../src/x25519.js';

const subtle = webcrypto.subtle as unknown as SubtleCrypto;
const hex = (b: Uint8Array): string => Buffer.from(b).toString('hex');
const fromHex = (h: string): Uint8Array => Uint8Array.from(Buffer.from(h, 'hex'));

// Low-order and non-canonical u-coordinates (libsodium's blocklist), with and without the top bit set.
const EDGE = [
	'0000000000000000000000000000000000000000000000000000000000000000',
	'0100000000000000000000000000000000000000000000000000000000000000',
	'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800',
	'5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157',
	'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
	'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
	'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'
].flatMap((h) => [h, h.slice(0, 62) + (parseInt(h.slice(62), 16) | 0x80).toString(16)]);

// A Web Crypto that counts the X25519 it does.
const counting = () => {
	const n = { derived: 0 };
	const s = {
		importKey: (...a: Parameters<SubtleCrypto['importKey']>) => subtle.importKey(...a),
		deriveBits: async (...a: Parameters<SubtleCrypto['deriveBits']>) => {
			const bits = await subtle.deriveBits(...a);
			n.derived++;
			return bits;
		}
	} as unknown as SubtleCrypto;
	return { s, n };
};

describe("box keys by Web Crypto equal tweetnacl's", () => {
	it('for random keys, and for every low-order and non-canonical public key', async () => {
		for (let round = 0; round < 4; round++) {
			const sk = nacl.box.keyPair().secretKey;
			const pks = [
				...Array.from({ length: 500 }, () => nacl.randomBytes(32)),
				...EDGE.map(fromHex)
			];
			const { s, n } = counting();
			const got = await boxKeys(pks, sk, { subtle: s });
			expect(got.map(hex)).toEqual(pks.map((pk) => hex(nacl.box.before(pk, sk))));
			// the native path did the work
			expect(n.derived).toBeGreaterThanOrEqual(500);
		}
	});

	it('without Web Crypto X25519, tweetnacl does all of it', async () => {
		const sk = nacl.box.keyPair().secretKey;
		const pks = Array.from({ length: 50 }, () => nacl.randomBytes(32));
		const none = await boxKeys(pks, sk, { subtle: undefined });
		const refusing = await boxKeys(pks, sk, {
			subtle: {
				importKey: () => Promise.reject(new Error('X25519 is not supported'))
			} as unknown as SubtleCrypto
		});
		expect(none.map(hex)).toEqual(pks.map((pk) => hex(nacl.box.before(pk, sk))));
		expect(refusing.map(hex)).toEqual(pks.map((pk) => hex(nacl.box.before(pk, sk))));
	});
});

describe('openEnvelopes is openEnvelope, envelope by envelope', () => {
	it('own notes (tagged and untagged), others, corrupt, short and low-order envelopes', async () => {
		const me = nacl.box.keyPair();
		const other = nacl.box.keyPair();
		const envs: Uint8Array[] = [];
		for (let i = 0; i < 60; i++) {
			const note = { v: BigInt(1000 + i), rho: `rho${i}`, rcm: `rcm${i}` };
			envs.push(
				sealNote(i % 3 === 0 ? me.publicKey : other.publicKey, note, { viewTag: i % 2 === 0 })
			);
		}
		const corrupt = envs[0].slice();
		corrupt[corrupt.length - 1] ^= 1;
		envs.push(
			corrupt,
			new Uint8Array(40),
			...EDGE.map((h) => {
				const e = envs[3].slice();
				e.set(fromHex(h), 0);
				return e;
			})
		);
		const got = await openEnvelopes(me.secretKey, envs);
		expect(got).toEqual(envs.map((e) => openEnvelope(me.secretKey, e)));
		expect(got.filter((n) => n !== null)).toHaveLength(20);
	});
});

// A note log: every 7th note is the account's, and every other one of those is spent 3 notes later.
const fakeWasm = {
	note_commitment_hex: (v: bigint, pk: string, rho: string, rcm: string): string =>
		hex(nacl.hash(new TextEncoder().encode(`cm|${v}|${pk}|${rho}|${rcm}`)).slice(0, 32)),
	note_nullifier_hex: (nk: string, rho: string): string =>
		hex(nacl.hash(new TextEncoder().encode(`nf|${nk}|${rho}`)).slice(0, 32)),
	field_from_seed: (): string => '00'.repeat(32)
};
const me = nacl.box.keyPair();
const account = { nk: 'nk-me', pk: 'pk-me', encSk: me.secretKey };
const someone = nacl.box.keyPair();
const P = BLOCKS_PER_PAGE;
const LENGTH = 2 * P + 100;
const blocks = Array.from({ length: LENGTH }, (_, i) => {
	const mine = i % 7 === 0;
	const note = { v: BigInt(i + 1), rho: `rho-${i}`, rcm: `rcm-${i}` };
	const cm = fakeWasm.note_commitment_hex(
		note.v,
		mine ? account.pk : 'pk-someone',
		note.rho,
		note.rcm
	);
	const nullifiers = i % 14 === 3 ? [fakeWasm.note_nullifier_hex(account.nk, `rho-${i - 3}`)] : [];
	return {
		id: BigInt(i),
		block: {
			Map: [
				['note_position', { Nat: BigInt(i) }],
				['commitment', { Blob: fromHex(cm) }],
				['origin', { Text: 'transfer' }],
				['note_ciphertext', { Blob: sealNote(mine ? me.publicKey : someone.publicKey, note) }],
				['nullifiers', { Array: nullifiers.map((nf) => ({ Blob: fromHex(nf) })) }],
				['note_root_after', { Blob: fromHex(cm) }]
			]
		}
	};
});
const ledgerOf = () => {
	const sent = { blocks: 0 };
	const ledger = {
		status: async () => ({ log_length: BigInt(LENGTH) }),
		icrc3_get_blocks: async ([{ start, length }]: { start: bigint; length: bigint }[]) => {
			const from = Number(start);
			const to = Math.min(LENGTH, from + Number(length));
			sent.blocks += to - from;
			return { log_length: BigInt(LENGTH), blocks: blocks.slice(from, to), archived_blocks: [] };
		}
	} as unknown as PoolActor;
	return { ledger, sent };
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
const device = { custody: 'ii-vetkey' as const, cacheKey: new Uint8Array(32).fill(9) };

const mirrorOf = (ledger: PoolActor, store: CacheStore | null = null): LogMirror =>
	createLogMirror({
		account: device,
		store,
		ledger: async () => ledger,
		checkpoint: async () => null
	});

describe("the note search reads the device's copy of the log", () => {
	beforeEach(() => {
		configureZk(mainnet({ keysBase: 'unused' }));
	});

	for (const birthday of [0, P + 40]) {
		it(`finds the same notes and reads each block once, not twice (birthday ${birthday})`, async () => {
			const plain = ledgerOf();
			const before = await scanNotes({ ledger: plain.ledger }, fakeWasm, account, { birthday });
			// what the engine did before: the search's own read, then its copy of the log from the birthday
			await mirrorOf(plain.ledger).cover(birthday);

			const withCopy = ledgerOf();
			const log = mirrorOf(withCopy.ledger);
			const after = await scanNotes({ ledger: withCopy.ledger, log }, fakeWasm, account, {
				birthday
			});
			// the engine's own cover after the search: nothing left to read
			await log.cover(birthday);

			expect(after).toEqual(before);
			expect(after.notes.length).toBeGreaterThan(0);
			// spent ones are out
			expect(after.notes.every((n) => n.position % 14 === 7)).toBe(true);
			// before: the search read from its birthday's page on, and the copy (no pool checkpoints) the whole log
			expect(plain.sent.blocks).toBe(LENGTH - Math.floor(birthday / P) * P + LENGTH);
			expect(withCopy.sent.blocks).toBe(LENGTH);
		});
	}

	it('a cached cursor still searches only the tail, from the copy', async () => {
		const { ledger, sent } = ledgerOf();
		const log = mirrorOf(ledger);
		const cursor = LENGTH - 50;
		const tail = await scanNotes({ ledger, log }, fakeWasm, account, { birthday: 0, cursor });
		const direct = await scanNotes({ ledger: ledgerOf().ledger }, fakeWasm, account, {
			birthday: 0,
			cursor
		});
		expect(tail).toEqual(direct);
		expect(tail.scanned).toBe(50);
		expect(sent.blocks).toBe(LENGTH);
	});

	it("a copy kept on the device gives the next session's search its full pages", async () => {
		const { store } = memoryStore();
		await mirrorOf(ledgerOf().ledger, store).sync();
		const next = ledgerOf();
		const log = mirrorOf(next.ledger, store);
		const found = await scanNotes({ ledger: next.ledger, log }, fakeWasm, account, {
			birthday: 0
		});
		const direct = await scanNotes({ ledger: ledgerOf().ledger }, fakeWasm, account, {
			birthday: 0
		});
		expect(found).toEqual(direct);
		// only the last stored page (its check) and the incomplete page were read again
		expect(next.sent.blocks).toBe(P + 100);
	});

	it('a record the copy cannot give sends the search to the ledger, with the same result', async () => {
		const { ledger, sent } = ledgerOf();
		const real = mirrorOf(ledger);
		const log: LogMirror = {
			...real,
			get cursor() {
				return real.cursor;
			},
			get origin() {
				return real.origin;
			},
			cover: (position) => real.cover(position),
			blockAt: async (position) => (position === P + 3 ? undefined : real.blockAt(position))
		};
		const found = await scanNotes({ ledger, log }, fakeWasm, account, { birthday: 0 });
		const direct = await scanNotes({ ledger: ledgerOf().ledger }, fakeWasm, account, {
			birthday: 0
		});
		expect(found).toEqual(direct);
		// the copy's read, then the search's own
		expect(sent.blocks).toBe(2 * LENGTH);
	});
});
