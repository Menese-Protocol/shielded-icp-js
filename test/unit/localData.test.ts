// clearLocalData deletes both databases the engine keeps, treats a delete another tab is holding
// up as done, and reports a delete the browser refuses.
import { describe, expect, it } from 'vitest';
import { clearLocalData, KEYSET_CACHE_DB, NOTE_CACHE_DB } from '../../src/local-data.js';

type Outcome = 'success' | 'blocked' | 'error';
const fakeIndexedDb = (outcomes: Record<string, Outcome>) => {
	const deleted: string[] = [];
	const factory = {
		deleteDatabase: (name: string) => {
			deleted.push(name);
			const request: any = { error: new Error(`refused ${name}`) };
			queueMicrotask(() => {
				const outcome = outcomes[name] ?? 'success';
				if (outcome === 'success') request.onsuccess?.();
				else if (outcome === 'blocked') request.onblocked?.();
				else request.onerror?.();
			});
			return request;
		}
	};
	return { factory: factory as unknown as IDBFactory, deleted };
};

describe('clearLocalData', () => {
	it('deletes the note cache and the proving-key cache', async () => {
		const { factory, deleted } = fakeIndexedDb({});
		await clearLocalData(factory);
		expect(deleted.sort()).toEqual([KEYSET_CACHE_DB, NOTE_CACHE_DB].sort());
		expect(NOTE_CACHE_DB).toBe('picp-readpath');
		expect(KEYSET_CACHE_DB).toBe('zk-ledger-keyset');
	});
	it('resolves when another tab holds a database (the delete completes when it closes)', async () => {
		const { factory } = fakeIndexedDb({ [NOTE_CACHE_DB]: 'blocked' });
		await expect(clearLocalData(factory)).resolves.toBeUndefined();
	});
	it('rejects when the browser refuses a delete', async () => {
		const { factory } = fakeIndexedDb({ [KEYSET_CACHE_DB]: 'error' });
		await expect(clearLocalData(factory)).rejects.toThrow(/refused zk-ledger-keyset/);
	});
	it('does nothing where there is no IndexedDB', async () => {
		await expect(clearLocalData(undefined)).resolves.toBeUndefined();
	});
});
