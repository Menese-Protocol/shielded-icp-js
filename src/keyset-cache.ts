// Persistent store for the proving keyset.
//
// The keyset is 8,903,520 bytes (transfer_pk 8,454,480 + deposit_pk 449,040) and would otherwise be
// re-fetched on every cold start. This caches the BYTES across sessions, keyed by the on-chain
// verifying-key anchor digest, so a key rotation invalidates the entry automatically: the digest covers
// both verifying keys, so a rotated key simply produces a different key and the old entry is never
// looked up again.
//
// WHAT IS CACHED, AND WHAT IS NOT. The bytes are cached; the verdict is not. Every cache hit still
// recomputes the SHA-256 of the proving keys and compares them against the manifest hashes stored
// alongside them, exactly as a cold load does. Skipping that would make a writable IndexedDB entry
// as authoritative as a certified anchor, which is the opposite of what the binding exists for.
// What the cache actually saves is the 8.5 MiB network round-trip, not the verification.
//
// The store is injectable so the load path can be measured and tested without a browser.

export interface KeysetManifest {
	format: number;
	proof_system: string;
	curve: string;
	publicly_reproducible_toxic_waste?: unknown;
	transfer_pk_sha256: string;
	deposit_pk_sha256: string;
	transfer_vk_sha256: string;
	deposit_vk_sha256: string;
	[field: string]: unknown;
}

export interface CachedKeyset {
	manifest: KeysetManifest;
	transfer: ArrayBuffer;
	deposit: ArrayBuffer;
	transferVkBytes: ArrayBuffer;
	depositVkBytes: ArrayBuffer;
}

export interface KeysetStore {
	get(key: string): Promise<CachedKeyset | null>;
	put(key: string, value: CachedKeyset): Promise<void>;
	clear(): Promise<void>;
}

import { KEYSET_CACHE_DB } from './local-data.js';

const DB_NAME = KEYSET_CACHE_DB;
const DB_VERSION = 1;
const STORE = 'keysets';

/// An in-memory store with the same three methods, for tests and measurement harnesses.
export const memoryKeysetStore = (): KeysetStore => {
	const entries = new Map<string, CachedKeyset>();
	return {
		get: (key) => Promise.resolve(entries.get(key) ?? null),
		put: (key, value) => {
			entries.set(key, value);
			return Promise.resolve();
		},
		clear: () => {
			entries.clear();
			return Promise.resolve();
		}
	};
};

const openDatabase = (indexedDB: IDBFactory): Promise<IDBDatabase> =>
	new Promise((resolve, reject) => {
		const request = indexedDB.open(DB_NAME, DB_VERSION);
		request.onupgradeneeded = () => {
			const db = request.result;
			if (!db.objectStoreNames.contains(STORE)) {
				db.createObjectStore(STORE);
			}
		};
		request.onsuccess = () => resolve(request.result);
		request.onerror = () => reject(request.error);
	});

const transact = <T>(
	db: IDBDatabase,
	mode: IDBTransactionMode,
	run: (store: IDBObjectStore) => IDBRequest | null
): Promise<T | null> =>
	new Promise((resolve, reject) => {
		const tx = db.transaction(STORE, mode);
		const request = run(tx.objectStore(STORE));
		tx.onabort = () => reject(tx.error);
		if (request === null) {
			tx.oncomplete = () => resolve(null);
		} else {
			request.onsuccess = () => resolve((request.result as T | undefined) ?? null);
			request.onerror = () => reject(request.error);
		}
	});

/// The browser store. Returns null when IndexedDB is unavailable — a private-mode window or a
/// hardened profile must still be able to load the keyset, just without the cache.
export const indexedDbKeysetStore = (
	indexedDB: IDBFactory | undefined = globalThis.indexedDB
): KeysetStore | null => {
	if (indexedDB === undefined) {
		return null;
	}
	let handle: IDBDatabase | null = null;
	const db = async (): Promise<IDBDatabase> => (handle ??= await openDatabase(indexedDB));
	return {
		get: async (key) => {
			try {
				return await transact<CachedKeyset>(await db(), 'readonly', (store) => store.get(key));
			} catch {
				return null; // a cache that cannot be read is a cache miss, never an error
			}
		},
		put: async (key, value) => {
			try {
				await transact(await db(), 'readwrite', (store) => store.put(value, key));
			} catch {
				// quota, private mode, a locked database: the load already succeeded without it
			}
		},
		clear: async () => {
			try {
				await transact(await db(), 'readwrite', (store) => store.clear());
			} catch {
				// a cache that cannot be cleared is left for the next load's integrity check
			}
		}
	};
};

/// The store a browser gets by default, or null outside one.
export const defaultKeysetStore = (): KeysetStore | null => {
	try {
		return indexedDbKeysetStore();
	} catch {
		return null;
	}
};
