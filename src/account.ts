// Shielded account keys.
//
// The directory asks the IC's vetKey system for a deterministic principal-bound key, encrypted to a
// fresh one-use browser transport key. The browser verifies it and derives the spend and note-opening
// keys in memory. The wallet's own sign-in key is never exported, and no shielded secret is persisted.
// Signing in with the same identity on any device derives the identical keys again.
import { EncryptedVetKey, TransportSecretKey, type VetKey } from '@dfinity/vetkeys';
import type { Principal } from '@icp-sdk/core/principal';
import nacl from 'tweetnacl';
import { directoryKey } from './envelope.js';
import type { DirectoryActor } from './ic.js';
import type { ProverModule } from './prover-module.js';

export interface ShieldedAccount {
	/// spend key (hex field element)
	nk: string;
	/// shielded address (hex)
	pk: string;
	/// X25519 note-opening key pair
	encPk: Uint8Array;
	encSk: Uint8Array;
	/// key of the encrypted local note cache (principal-bound, session-derived)
	cacheKey: Uint8Array;
	/// key of the directory-held sealed birthday record
	birthdayKey: Uint8Array;
	custody: 'ii-vetkey';
	/// In memory only, never persisted: opens claimable-payment envelopes addressed to this principal.
	vetKey: VetKey;
	/// null ⇒ no locally-known birthday (recovered from the cache or the directory record on sync).
	birthday: number | null;
}

/// The derivations a shielded account needs from the prover module.
export type AccountProver = Pick<ProverModule, 'field_from_seed' | 'shielded_address'>;

const asBytes = (value: Uint8Array | number[]): Uint8Array => new Uint8Array(value);

/// Recover the same account on any device authenticated as the same principal. The transport
/// secret and derived seeds are deliberately ephemeral; only public keys are returned on-chain.
export const vetkeyShieldedAccountFor = async (
	wasm: AccountProver,
	actors: { principal: Principal; directory: DirectoryActor },
	birthday: number | null = null
): Promise<ShieldedAccount> => {
	const input = asBytes(actors.principal.toUint8Array());
	const transport = TransportSecretKey.random();
	// The key the vetKey must verify under is derived from the IC master key, not taken on trust.
	const [derivedPublicKey, encryptedResult] = await Promise.all([
		directoryKey(actors.directory),
		actors.directory.derive_shielded_key(transport.publicKeyBytes())
	]);
	if ('err' in encryptedResult) {
		throw new Error(`vetKey derivation failed: ${encryptedResult.err}`);
	}

	const encryptedVetKey = EncryptedVetKey.deserialize(asBytes(encryptedResult.ok));
	const vetKey = encryptedVetKey.decryptAndVerify(transport, derivedPublicKey, input);
	const nkSeed = vetKey.deriveSymmetricKey('picp-shielded-account/nk/v1', 64);
	const encSeed = vetKey.deriveSymmetricKey('picp-shielded-account/x25519/v1', 32);
	// Symmetric key for the encrypted local cache (wallet.saveCache): principal-bound and session-
	// derived, so another principal's cache fails authentication and only this session can read it.
	const cacheKey = vetKey.deriveSymmetricKey('picp-shielded-account/cache/v1', 32);
	// Symmetric key for the DIRECTORY-held sealed birthday record (wallet.recoverBirthday /
	// publishBirthday) — its own info-string, so it is independent of the cache key (a directory
	// record can never be opened with the cache key or vice versa) and reproducible with no local
	// state on any device that authenticates as this principal. Session-lifetime like cacheKey.
	const birthdayKey = vetKey.deriveSymmetricKey('picp-shielded-account/birthday/v1', 32);
	try {
		const nk = wasm.field_from_seed(nkSeed);
		const pair = nacl.box.keyPair.fromSecretKey(encSeed);
		return {
			nk,
			pk: wasm.shielded_address(nk),
			encPk: pair.publicKey,
			encSk: pair.secretKey,
			cacheKey: new Uint8Array(cacheKey),
			birthdayKey: new Uint8Array(birthdayKey),
			custody: 'ii-vetkey',
			vetKey,
			birthday
		};
	} finally {
		nkSeed.fill(0);
		encSeed.fill(0);
	}
};

export const encPkHex = (encPk: Uint8Array): string =>
	Array.from(encPk, (b) => b.toString(16).padStart(2, '0')).join('');
