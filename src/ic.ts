// IC agent and typed actors for the shielded-ledger client.
import {
	Actor,
	AnonymousIdentity,
	HttpAgent,
	type ActorMethod,
	type ActorSubclass,
	type Identity
} from '@icp-sdk/core/agent';
import type { IDL } from '@icp-sdk/core/candid';
import { Ed25519KeyIdentity } from '@icp-sdk/core/identity';
import { Principal } from '@icp-sdk/core/principal';
import { CANISTERS, HOST } from './config.js';
// The pool actor encodes each call with the bindings of the interface the pool publishes.
import type { LogMirror } from './log-mirror.js';
import { poolActor, type PoolActor } from './pool-interface.js';

// ---- the ICRC-1/2 surface the client uses on the pool's token (ICP on mainnet) ----

export interface IcrcAccount {
	owner: Principal;
	subaccount: [] | [Uint8Array];
}
export type ApproveError =
	| { GenericError: { message: string; error_code: bigint } }
	| { TemporarilyUnavailable: null }
	| { Duplicate: { duplicate_of: bigint } }
	| { BadFee: { expected_fee: bigint } }
	| { AllowanceChanged: { current_allowance: bigint } }
	| { CreatedInFuture: { ledger_time: bigint } }
	| { TooOld: null }
	| { Expired: { ledger_time: bigint } }
	| { InsufficientFunds: { balance: bigint } };
export interface ApproveArgs {
	fee: [] | [bigint];
	memo: [] | [Uint8Array];
	from_subaccount: [] | [Uint8Array];
	created_at_time: [] | [bigint];
	amount: bigint;
	expected_allowance: [] | [bigint];
	expires_at: [] | [bigint];
	spender: IcrcAccount;
}
export interface TokenService {
	icrc1_balance_of: ActorMethod<[IcrcAccount], bigint>;
	icrc1_fee: ActorMethod<[], bigint>;
	icrc2_approve: ActorMethod<[ApproveArgs], { Ok: bigint } | { Err: ApproveError }>;
}

const tokenIdl: IDL.InterfaceFactory = ({ IDL }) => {
	const Account = IDL.Record({ owner: IDL.Principal, subaccount: IDL.Opt(IDL.Vec(IDL.Nat8)) });
	const ApproveError = IDL.Variant({
		GenericError: IDL.Record({ message: IDL.Text, error_code: IDL.Nat }),
		TemporarilyUnavailable: IDL.Null,
		Duplicate: IDL.Record({ duplicate_of: IDL.Nat }),
		BadFee: IDL.Record({ expected_fee: IDL.Nat }),
		AllowanceChanged: IDL.Record({ current_allowance: IDL.Nat }),
		CreatedInFuture: IDL.Record({ ledger_time: IDL.Nat64 }),
		TooOld: IDL.Null,
		Expired: IDL.Record({ ledger_time: IDL.Nat64 }),
		InsufficientFunds: IDL.Record({ balance: IDL.Nat })
	});
	return IDL.Service({
		icrc1_balance_of: IDL.Func([Account], [IDL.Nat], ['query']),
		icrc1_fee: IDL.Func([], [IDL.Nat], ['query']),
		icrc2_approve: IDL.Func(
			[
				IDL.Record({
					fee: IDL.Opt(IDL.Nat),
					memo: IDL.Opt(IDL.Vec(IDL.Nat8)),
					from_subaccount: IDL.Opt(IDL.Vec(IDL.Nat8)),
					created_at_time: IDL.Opt(IDL.Nat64),
					amount: IDL.Nat,
					expected_allowance: IDL.Opt(IDL.Nat),
					expires_at: IDL.Opt(IDL.Nat64),
					spender: Account
				})
			],
			[IDL.Variant({ Ok: IDL.Nat, Err: ApproveError })],
			[]
		)
	});
};

// ---- the directory (src/ShieldedDirectory.mo in the ledger repository) ----

export interface DirectoryEntry {
	shielded_pk: string;
	enc_pk: string;
}
export type UnitResult = { ok: null } | { err: string };
export interface DirectoryLimits {
	derivations_per_caller_per_day: bigint;
	derivations_per_hour: bigint;
	cycles_reserve: bigint;
}
export interface DirectoryService {
	vetkey_public_key: ActorMethod<[], Uint8Array>;
	derive_shielded_key: ActorMethod<[Uint8Array], { ok: Uint8Array } | { err: string }>;
	register: ActorMethod<[string, string], UnitResult>;
	set_birthday: ActorMethod<[Uint8Array], UnitResult>;
	get_birthday: ActorMethod<[], [] | [Uint8Array]>;
	lookup: ActorMethod<[Principal], [] | [DirectoryEntry]>;
	lookup_certified: ActorMethod<[Principal], [] | [DirectoryEntry]>;
	count: ActorMethod<[], bigint>;
	status: ActorMethod<
		[],
		{
			vetkd_key_name: string;
			administrator: Principal;
			limits: DirectoryLimits;
			registered: bigint;
			derivations_this_hour: bigint;
			cycles: bigint;
		}
	>;
	set_limits: ActorMethod<[DirectoryLimits], { ok: DirectoryLimits } | { err: string }>;
	set_administrator: ActorMethod<[Principal], UnitResult>;
}

const directoryIdl: IDL.InterfaceFactory = ({ IDL }) => {
	const Entry = IDL.Record({ shielded_pk: IDL.Text, enc_pk: IDL.Text });
	const Unit = IDL.Variant({ ok: IDL.Null, err: IDL.Text });
	const Limits = IDL.Record({
		derivations_per_caller_per_day: IDL.Nat,
		derivations_per_hour: IDL.Nat,
		cycles_reserve: IDL.Nat
	});
	return IDL.Service({
		vetkey_public_key: IDL.Func([], [IDL.Vec(IDL.Nat8)], []),
		derive_shielded_key: IDL.Func(
			[IDL.Vec(IDL.Nat8)],
			[IDL.Variant({ ok: IDL.Vec(IDL.Nat8), err: IDL.Text })],
			[]
		),
		register: IDL.Func([IDL.Text, IDL.Text], [Unit], []),
		set_birthday: IDL.Func([IDL.Vec(IDL.Nat8)], [Unit], []),
		get_birthday: IDL.Func([], [IDL.Opt(IDL.Vec(IDL.Nat8))], []),
		lookup: IDL.Func([IDL.Principal], [IDL.Opt(Entry)], ['query']),
		lookup_certified: IDL.Func([IDL.Principal], [IDL.Opt(Entry)], []),
		count: IDL.Func([], [IDL.Nat], ['query']),
		status: IDL.Func(
			[],
			[
				IDL.Record({
					vetkd_key_name: IDL.Text,
					administrator: IDL.Principal,
					limits: Limits,
					registered: IDL.Nat,
					derivations_this_hour: IDL.Nat,
					cycles: IDL.Nat
				})
			],
			['query']
		),
		set_limits: IDL.Func([Limits], [IDL.Variant({ ok: Limits, err: IDL.Text })], []),
		set_administrator: IDL.Func([IDL.Principal], [Unit], [])
	});
};

export type TokenActor = ActorSubclass<TokenService>;
export type DirectoryActor = ActorSubclass<DirectoryService>;

/// The actors an open account uses, signed by the user's identity.
export interface Actors {
	principal: Principal;
	ledger: PoolActor;
	token: TokenActor;
	directory: DirectoryActor;
	/// the device's copy of the note log, once the account is open (log-mirror.ts)
	log?: LogMirror;
}

/// Anonymous ledger and directory actors (receipt checks).
export interface AnonymousActors {
	ledger: PoolActor;
	directory: DirectoryActor;
}

const isLocal = (host: string): boolean => host.includes('127.0.0.1') || host.includes('localhost');

const agentFor = async (identity: Identity): Promise<HttpAgent> => {
	const agent = HttpAgent.createSync({ host: HOST, identity });
	// Root key must only be fetched against a local replica; on mainnet the
	// hardcoded NNS root key in the agent is the trust anchor.
	if (isLocal(HOST)) {
		await agent.fetchRootKey();
	}
	return agent;
};

/// Boot-time read-only ledger actor. The verifying-key anchor must be read BEFORE any
/// identity exists, because the keyset is loaded before the user connects.
export const anonymousLedger = async (): Promise<PoolActor> => {
	const agent = await agentFor(new AnonymousIdentity());
	return poolActor(agent, CANISTERS.zk_ledger);
};

/// Read-only directory actor with no identity: an address lookup made this way does not tell the
/// network who is about to pay whom.
export const anonymousDirectory = async (): Promise<DirectoryActor> => {
	const agent = await agentFor(new AnonymousIdentity());
	return Actor.createActor<DirectoryService>(directoryIdl, {
		agent,
		canisterId: CANISTERS.directory
	});
};

/// The token balance of `principal`'s default account, read with no identity: one query, so the
/// screen can show the public balance before the engine (prover, vetKey, scan) is open.
export const anonymousTokenBalance = async (principal: Principal): Promise<bigint> => {
	const agent = await agentFor(new AnonymousIdentity());
	const token = Actor.createActor<TokenService>(tokenIdl, { agent, canisterId: CANISTERS.token });
	return await token.icrc1_balance_of({ owner: principal, subaccount: [] });
};

/// A ledger actor signed by a brand-new identity, used for ONE private transfer and dropped. A
/// private transfer is authorised by its proof, not by its sender, so the network sees each one
/// come from a principal it has never seen and never will again, instead of from the user.
export const oneTimeLedger = async (): Promise<{ ledger: PoolActor; sender: Principal }> => {
	const identity = Ed25519KeyIdentity.generate();
	const agent = await agentFor(identity);
	return { ledger: poolActor(agent, CANISTERS.zk_ledger), sender: identity.getPrincipal() };
};

export const actorsFor = async (identity: Identity): Promise<Actors> => {
	const agent = await agentFor(identity);
	return {
		principal: identity.getPrincipal(),
		ledger: poolActor(agent, CANISTERS.zk_ledger),
		token: Actor.createActor<TokenService>(tokenIdl, { agent, canisterId: CANISTERS.token }),
		directory: Actor.createActor<DirectoryService>(directoryIdl, {
			agent,
			canisterId: CANISTERS.directory
		})
	};
};

export const poolPrincipal = (): Principal => Principal.fromText(CANISTERS.zk_ledger);

/// A checkpoint of the pool's note tree: its frontier (16 levels of 4 lanes), its root and its note
/// count, as the pool keeps one for each page of its note log.
export interface TreeStart {
	filled: string[];
	root: string;
	next_index: number;
}
interface CheckpointService {
	note_tree_checkpoint: ActorMethod<
		[bigint],
		[] | [{ filled: string[]; root: string; next_index: bigint }]
	>;
}
// The one method the client calls on a pool that keeps tree checkpoints, as the pool publishes it:
// `note_tree_checkpoint: (page: nat64) -> (opt TreeState) query`.
export const checkpointIdl: IDL.InterfaceFactory = ({ IDL }) => {
	const TreeState = IDL.Record({
		filled: IDL.Vec(IDL.Text),
		next_index: IDL.Nat64,
		root: IDL.Text
	});
	return IDL.Service({
		note_tree_checkpoint: IDL.Func([IDL.Nat64], [IDL.Opt(TreeState)], ['query'])
	});
};

/// The pool's tree checkpoint at or below a page of its note log, read with no identity; null when
/// there is none. A pool that keeps no checkpoints refuses the method, and that is an error here.
export const noteTreeCheckpoint = async (page: number): Promise<TreeStart | null> => {
	const agent = await agentFor(new AnonymousIdentity());
	const pool = Actor.createActor<CheckpointService>(checkpointIdl, {
		agent,
		canisterId: CANISTERS.zk_ledger
	});
	const [c] = await pool.note_tree_checkpoint(BigInt(page));
	if (c === undefined) {
		return null;
	}
	const next = Number(c.next_index);
	return Number.isSafeInteger(next) ? { filled: c.filled, root: c.root, next_index: next } : null;
};

/// Anonymous ledger and directory actors for an explicitly given network ({ host, zkLedger,
/// directory }), without touching the configured one: receipt checks run with these, so checking a
/// receipt never changes what an open engine talks to.
export const anonymousActorsAt = async ({
	host,
	zkLedger,
	directory
}: {
	host: string;
	zkLedger: string;
	directory: string;
}): Promise<AnonymousActors> => {
	const agent = HttpAgent.createSync({ host, identity: new AnonymousIdentity() });
	if (isLocal(host)) {
		await agent.fetchRootKey();
	}
	return {
		ledger: poolActor(agent, zkLedger),
		directory: Actor.createActor<DirectoryService>(directoryIdl, { agent, canisterId: directory })
	};
};
