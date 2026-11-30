// What the engine keeps on a device, and how a wallet removes it on sign-out.
//
// Two IndexedDB databases: the note cache (sealed with a key derived from the account's vetKey, so it
// opens for nobody else) and the proving-key cache (public bytes). Neither holds a secret, but either
// shows that the device has used a private balance, so a wallet that clears its storage on sign-out
// clears these too.

/// The note cache (wallet.ts indexedDbStore).
export const NOTE_CACHE_DB = 'picp-readpath';
/// The proving-key cache (keyset-cache.ts).
export const KEYSET_CACHE_DB = 'zk-ledger-keyset';

const deleteDatabase = (indexedDB: IDBFactory, name: string): Promise<void> =>
	new Promise((resolve, reject) => {
		const request = indexedDB.deleteDatabase(name);
		request.onsuccess = () => resolve();
		request.onerror = () => reject(request.error ?? new Error(`could not delete ${name}`));
		// another tab still has it open: the delete completes when that tab closes it
		request.onblocked = () => resolve();
	});

/// Delete everything the engine stored on this device. Close any open engine first. Resolves when both
/// databases are deleted (or scheduled for deletion while another tab holds them); rejects if the
/// browser refuses a delete. Outside a browser (no IndexedDB) there is nothing to delete.
export const clearLocalData = async (
	indexedDB: IDBFactory | undefined = globalThis.indexedDB
): Promise<void> => {
	if (indexedDB === undefined) {
		return;
	}
	await Promise.all(
		[NOTE_CACHE_DB, KEYSET_CACHE_DB].map((name) => deleteDatabase(indexedDB, name))
	);
};
