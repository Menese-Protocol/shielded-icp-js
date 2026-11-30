// Keyset loading and its binding to on-chain truth.
//
// The integrity story has two independent halves, and only the second one is worth anything on
// its own:
//
//   1. self-consistency — every key file hashes to what SETUP-MANIFEST.json says. The manifest
//      is served from the SAME origin as the files it describes, so an attacker who controls the
//      served assets replaces all five coherently and this passes. It catches corruption, never
//      substitution.
//   2. on-chain binding — the local verifying keys must equal the ones the ledger will actually
//      verify against, read from the canister's certified vk anchor. This is what makes a
//      coherent five-file swap fail, because the attacker cannot change canister state.
//
// Half 2 is mandatory here: loadKeyset REFUSES to return a keyset without an anchor rather than
// degrading to half 1, so no caller can accidentally re-create the old behaviour.
import { bytesToHex } from './hex.js';
import {
	defaultKeysetStore,
	type CachedKeyset,
	type KeysetManifest,
	type KeysetStore
} from './keyset-cache.js';

export const VK_ANCHOR_DOMAIN = 'zk-ledger/vk-anchor/v1';

/// The reply of the ledger's `verifying_key_anchor` query.
export interface VerifyingKeyAnchor {
	transfer_vk_hex: string;
	deposit_vk_hex: string;
	digest?: Uint8Array | number[] | string | null;
	epoch: bigint;
	frozen?: boolean;
	certified?: boolean;
}

export interface Keyset {
	transfer: Uint8Array;
	deposit: Uint8Array;
	fromCache: boolean;
	transferVk: string;
	depositVk: string;
	keysetEpoch: bigint;
	anchorCertified: boolean;
	manifest: KeysetManifest;
}

export interface LoadKeysetOptions {
	fetchImpl?: typeof fetch;
	/// undefined ⇒ the default store; null ⇒ no cache.
	store?: KeysetStore | null;
	base?: string;
}

export const sha256Hex = async (bytes: BufferSource): Promise<string> => {
	const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
	return bytesToHex(new Uint8Array(digest));
};

/// Recompute the canister's vk anchor digest from the key text alone, so the client never has to
/// trust the `digest` field of the reply it is checking. Must mirror Main.mo vkDigest().
export const anchorDigestHex = (transferVkHex: string, depositVkHex: string): Promise<string> =>
	sha256Hex(new TextEncoder().encode(VK_ANCHOR_DOMAIN + transferVkHex + depositVkHex));

const normaliseVk = (text: string): string => String(text).trim().toLowerCase();

const FETCH_ATTEMPTS = 4;
const PART_CONCURRENCY = 4;

/// One asset, retried with backoff on a network failure or a 5xx / 408 / 429. Any other status is
/// the server's answer and is returned to the caller unchanged.
const fetchRetrying = async (fetchImpl: typeof fetch, path: string): Promise<Response> => {
	for (let attempt = 1; ; attempt++) {
		let response: Response | null = null;
		let failure: unknown = null;
		try {
			response = await fetchImpl(path);
		} catch (e: unknown) {
			failure = e;
		}
		if (response !== null) {
			const transient =
				response.status >= 500 || response.status === 408 || response.status === 429;
			if (response.ok || !transient) {
				return response;
			}
			failure = new Error(`keyset asset ${path} returned HTTP ${response.status}`);
		}
		if (attempt >= FETCH_ATTEMPTS) {
			throw failure;
		}
		await new Promise((resolve) => setTimeout(resolve, 400 * 2 ** (attempt - 1)));
	}
};

const checkedResponse = async (fetchImpl: typeof fetch, path: string): Promise<Response> => {
	const response = await fetchRetrying(fetchImpl, path);
	if (!response.ok) {
		throw new Error(`keyset asset ${path} returned HTTP ${response.status}`);
	}
	return response;
};
const fetchBytes = async (fetchImpl: typeof fetch, path: string): Promise<ArrayBuffer> =>
	await (await checkedResponse(fetchImpl, path)).arrayBuffer();
const fetchJson = async <T>(fetchImpl: typeof fetch, path: string): Promise<T> =>
	(await (await checkedResponse(fetchImpl, path)).json()) as T;

interface PartsIndex {
	parts: string[];
	size: number;
}
const isPartsIndex = (x: unknown): x is PartsIndex =>
	typeof x === 'object' &&
	x !== null &&
	Array.isArray((x as PartsIndex).parts) &&
	typeof (x as PartsIndex).size === 'number';

/// A large key file, fetched as the parts listed in `<path>.parts.json` (written by
/// tools/split-zk-keys.mjs). The IC HTTP gateway streams a multi-megabyte asset chunk by chunk,
/// and on a phone that long response can fail with a 503; parts of 1 MiB each come back in one
/// response, download in parallel, and are retried one by one. The joined bytes are checked against
/// the manifest hash by the caller exactly as a whole-file download is. A keyset served without an
/// index (the local test harness) is fetched whole.
const fetchLarge = async (
	fetchImpl: typeof fetch,
	base: string,
	name: string
): Promise<ArrayBuffer> => {
	let index: unknown = null;
	try {
		const response = await fetchRetrying(fetchImpl, `${base}/${name}.parts.json`);
		if (response.ok) {
			index = await response.json();
		}
	} catch {
		index = null; // no index, or the host answered with something that is not one
	}
	if (!isPartsIndex(index)) {
		return fetchBytes(fetchImpl, `${base}/${name}`);
	}
	const { parts: names, size } = index;
	const parts = new Array<Uint8Array>(names.length);
	let next = 0;
	const worker = async (): Promise<void> => {
		while (next < names.length) {
			const i = next++;
			parts[i] = new Uint8Array(await fetchBytes(fetchImpl, `${base}/${names[i]}`));
		}
	};
	await Promise.all(Array.from({ length: Math.min(PART_CONCURRENCY, parts.length) }, worker));
	const total = parts.reduce((sum, part) => sum + part.length, 0);
	if (total !== size) {
		throw new Error(`keyset asset ${name}: parts add up to ${total} bytes, expected ${size}`);
	}
	const joined = new Uint8Array(total);
	let offset = 0;
	for (const part of parts) {
		joined.set(part, offset);
		offset += part.length;
	}
	return joined.buffer;
};

const isComplete = (c: CachedKeyset | null): c is CachedKeyset =>
	c !== null &&
	Boolean(c.manifest) &&
	Boolean(c.transfer) &&
	Boolean(c.deposit) &&
	Boolean(c.transferVkBytes) &&
	Boolean(c.depositVkBytes);

/// Load the served keyset and bind it to the canister's certified verifying-key anchor.
///
/// `anchor` is the reply of the ledger's `verifying_key_anchor` query:
///   { transfer_vk_hex, deposit_vk_hex, digest, epoch, certified }
/// Throws — never returns a partially-checked keyset — on any mismatch, and names what
/// mismatched so the UI can say what was actually checked rather than showing a generic error.
export const loadKeyset = async (
	anchor: VerifyingKeyAnchor | null | undefined,
	options: LoadKeysetOptions = {}
): Promise<Keyset> => {
	const fetchImpl = options.fetchImpl ?? globalThis.fetch;
	if (
		anchor === null ||
		anchor === undefined ||
		typeof anchor.transfer_vk_hex !== 'string' ||
		typeof anchor.deposit_vk_hex !== 'string'
	) {
		throw new Error(
			'refusing to load proving keys: no on-chain verifying-key anchor was supplied, so the ' +
				'served keyset could only be checked against a manifest from the same origin'
		);
	}
	if (anchor.transfer_vk_hex.length === 0 || anchor.deposit_vk_hex.length === 0) {
		throw new Error(
			'refusing to load proving keys: the ledger reports no configured verifying keys'
		);
	}

	// The cache key is the anchor digest recomputed from the anchor's own verifying keys, so a key
	// rotation produces a different key and the previous entry is simply never looked up again. No
	// eviction logic, no version field to forget to bump.
	const cacheKey = await anchorDigestHex(anchor.transfer_vk_hex, anchor.deposit_vk_hex);
	const store = options.store === undefined ? defaultKeysetStore() : options.store;

	let keyset: CachedKeyset;
	let fromCache = false;

	const cached = store === null ? null : await store.get(cacheKey);
	if (isComplete(cached)) {
		keyset = cached;
		fromCache = true;
	} else {
		const base = options.base ?? '/keys';
		const [manifest, transfer, deposit, transferVkBytes, depositVkBytes] = await Promise.all([
			fetchJson<KeysetManifest>(fetchImpl, `${base}/SETUP-MANIFEST.json`),
			fetchLarge(fetchImpl, base, 'transfer_pk.bin'),
			fetchLarge(fetchImpl, base, 'deposit_pk.bin'),
			fetchBytes(fetchImpl, `${base}/transfer_vk.hex`),
			fetchBytes(fetchImpl, `${base}/deposit_vk.hex`)
		]);
		keyset = { manifest, transfer, deposit, transferVkBytes, depositVkBytes };
	}
	const { manifest, transfer, deposit, transferVkBytes, depositVkBytes } = keyset;

	if (
		manifest.format !== 1 ||
		manifest.proof_system !== 'Groth16' ||
		manifest.curve !== 'BLS12-381'
	) {
		throw new Error('unsupported or malformed proving-key manifest');
	}
	// Any truthy value refuses (a manifest may say 1 or "yes"): the check must never be weaker than this.
	if (manifest.publicly_reproducible_toxic_waste) {
		throw new Error('refusing proving keys made with the public deterministic test setup');
	}
	// Run on EVERY load, cached or not. A cache hit skips the network, never the verification —
	// IndexedDB is writable by anything running on this origin, and treating a stored blob as
	// pre-verified would make it as authoritative as the certified anchor.
	const expected: [keyof KeysetManifest & string, ArrayBuffer][] = [
		['transfer_pk_sha256', transfer],
		['deposit_pk_sha256', deposit],
		['transfer_vk_sha256', transferVkBytes],
		['deposit_vk_sha256', depositVkBytes]
	];
	for (const [field, bytes] of expected) {
		const actual = await sha256Hex(bytes);
		if (actual !== manifest[field]) {
			// A corrupt cache entry must not be a dead end: drop it so the next load re-fetches.
			if (fromCache && store !== null) {
				await store.clear();
			}
			throw new Error(`keyset integrity mismatch: ${field}`);
		}
	}

	const decoder = new TextDecoder();
	const transferVk = decoder.decode(transferVkBytes).trim();
	const depositVk = decoder.decode(depositVkBytes).trim();

	// --- the binding the manifest cannot provide ---
	if (normaliseVk(transferVk) !== normaliseVk(anchor.transfer_vk_hex)) {
		throw new Error(
			`verifying-key mismatch: the served transfer_vk.hex is not the transfer verifying key this ` +
				`ledger verifies against (on-chain keyset epoch ${anchor.epoch}). Proofs built with these ` +
				`proving keys would be rejected on-chain.`
		);
	}
	if (normaliseVk(depositVk) !== normaliseVk(anchor.deposit_vk_hex)) {
		throw new Error(
			`verifying-key mismatch: the served deposit_vk.hex is not the deposit verifying key this ` +
				`ledger verifies against (on-chain keyset epoch ${anchor.epoch}).`
		);
	}
	// Defence in depth: recompute the anchor digest from the key text, so a reply whose digest
	// field disagrees with its own vk fields is refused rather than silently trusted.
	if (anchor.digest !== undefined && anchor.digest !== null) {
		const recomputed = await anchorDigestHex(anchor.transfer_vk_hex, anchor.deposit_vk_hex);
		const reported =
			typeof anchor.digest === 'string'
				? anchor.digest.toLowerCase()
				: bytesToHex(new Uint8Array(anchor.digest));
		if (recomputed !== reported) {
			throw new Error(
				'verifying-key anchor is internally inconsistent: its digest does not cover the verifying ' +
					'keys it reports, so it cannot be used to bind the local keyset'
			);
		}
	}

	// Stored only after every check above has passed, so a poisoned response is never persisted.
	if (store !== null && !fromCache) {
		await store.put(cacheKey, { manifest, transfer, deposit, transferVkBytes, depositVkBytes });
	}

	return {
		transfer: new Uint8Array(transfer),
		deposit: new Uint8Array(deposit),
		fromCache,
		// The ON-CHAIN text is returned, not the served file. They are byte-equal by the checks
		// above, and returning the on-chain one means every downstream consumer — including the
		// proving-key lineage check — is fed ledger truth by construction.
		transferVk: anchor.transfer_vk_hex,
		depositVk: anchor.deposit_vk_hex,
		keysetEpoch: anchor.epoch,
		anchorCertified: anchor.certified === true,
		manifest
	};
};
