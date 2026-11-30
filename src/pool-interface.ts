// Which interface a shielded pool runs, and an actor that speaks it.
//
// The pools' hardening release (MPV proposals H1 and H2) changes the integer arguments of several pool
// methods from `nat` to `nat64`; a call encoded with the other set of types is refused while decoding. The
// client therefore reads the interface each pool publishes (its `candid:service` metadata, a certified
// read_state answer) and encodes every call with the matching bindings, so the same build works before
// and after the upgrade executes.
import {
	Actor,
	CanisterStatus,
	type ActorMethod,
	type ActorSubclass,
	type HttpAgent
} from '@icp-sdk/core/agent';
import { IDL } from '@icp-sdk/core/candid';
import { Principal } from '@icp-sdk/core/principal';
import { idlFactory as liveIdl } from './declarations/zk_ledger.did.js';
import { idlFactory as hardeningIdl } from './declarations/zk_ledger_h.did.js';
import type {
	_SERVICE,
	DepositArgs,
	MutationResult,
	TransferArgs
} from './declarations/zk_ledger_h.types.js';

export const LIVE = 'live';
export const HARDENING = 'hardening';
export type PoolInterfaceKind = typeof LIVE | typeof HARDENING;

/// A `shield` / `confidential_transfer` argument as the pool actor accepts it: the hardening interface
/// carries `work` (proof-work.ts sendWithWork always sets it there), the live interface has no such field.
export type WithOptionalWork<T extends { work: [] | [Uint8Array] }> = Omit<T, 'work'> & {
	work?: T['work'];
};
export type ShieldArgs = WithOptionalWork<DepositArgs>;
export type ConfidentialTransferArgs = WithOptionalWork<TransferArgs>;

/// The pool actor: every method of the interface the pool publishes. `nat` and `nat64` are both `bigint`,
/// so one set of TypeScript types describes both interfaces; only `work` differs.
export type PoolService = Omit<_SERVICE, 'shield' | 'confidential_transfer'> & {
	shield: ActorMethod<[ShieldArgs], MutationResult>;
	confidential_transfer: ActorMethod<[ConfidentialTransferArgs], MutationResult>;
};
export type PoolActor = ActorSubclass<PoolService>;

/// A principal from its text or from a Principal (possibly from another copy of the principal package).
export const toPrincipal = (p: string | { toText(): string }): Principal =>
	typeof p === 'string' ? Principal.fromText(p) : Principal.fromText(p.toText());

// `claim_envelopes` is one of the methods whose arguments changed; its signature tells the two apart.
// `\bnat\b` does not match `nat64` (no word boundary between "t" and "6").
const HARDENING_SIG = /\bclaim_envelopes\s*:\s*\([^)]*\bnat64\b/;
const LIVE_SIG = /\bclaim_envelopes\s*:\s*\([^)]*\bnat\b/;

/// The bindings a published `candid:service` text calls for. Throws on an interface this client does not
/// know, rather than guessing.
export const classifyCandid = (text: unknown): PoolInterfaceKind => {
	if (typeof text !== 'string' || text.length === 0) {
		throw new Error('the pool publishes no interface');
	}
	if (HARDENING_SIG.test(text)) {
		return HARDENING;
	}
	if (LIVE_SIG.test(text)) {
		return LIVE;
	}
	throw new Error("the pool's interface is not one this client knows");
};

// One read per pool per session; a failed read is not kept, so the next call reads again.
const kinds = new Map<string, Promise<PoolInterfaceKind>>();

/// The interface `canisterId` runs, read from its `candid:service` metadata. `refresh` reads it again
/// (after the pool was upgraded under an open session).
export const poolInterface = (
	agent: HttpAgent,
	canisterId: string | Principal,
	{ refresh = false }: { refresh?: boolean } = {}
): Promise<PoolInterfaceKind> => {
	const id = toPrincipal(canisterId);
	const key = id.toText();
	if (refresh) {
		kinds.delete(key);
	}
	let kind = kinds.get(key);
	if (kind === undefined) {
		const read: Promise<PoolInterfaceKind> = CanisterStatus.request({
			agent,
			canisterId: id,
			paths: ['candid']
		}).then((m) => classifyCandid(m.get('candid')));
		read.catch(() => {
			if (kinds.get(key) === read) {
				kinds.delete(key);
			}
		});
		kinds.set(key, read);
		kind = read;
	}
	return kind;
};

const methodsOf = (idl: IDL.InterfaceFactory): string[] =>
	idl({ IDL })._fields.map(([name]) => name);
const METHODS = new Set([...methodsOf(liveIdl), ...methodsOf(hardeningIdl)]);

// What the agent reports when a canister refused a call's argument while decoding it. Such a call never
// ran, so sending it again with the other bindings is safe.
const DECODE_REFUSAL = /IDL error|failed to decode|Deserialize error|decoding|invalid type/i;

export const errorText = (e: unknown): string => (e instanceof Error ? e.message : String(e));

type MethodTable = Record<string, ActorMethod | undefined>;

const registry = new WeakMap<object, { agent: HttpAgent; canisterId: Principal }>();

/// An actor for the pool `canisterId` that encodes each call with the bindings of the interface the pool
/// publishes. Every other property (Actor.canisterIdOf among them) is the actor's own.
export const poolActor = (agent: HttpAgent, canisterId: string | Principal): PoolActor => {
	const actors: Record<PoolInterfaceKind, MethodTable> = {
		[LIVE]: Actor.createActor<MethodTable>(liveIdl, { agent, canisterId }),
		[HARDENING]: Actor.createActor<MethodTable>(hardeningIdl, { agent, canisterId })
	};
	const call = (kind: PoolInterfaceKind, method: string, args: unknown[]): Promise<unknown> => {
		const f = actors[kind][method];
		if (typeof f !== 'function') {
			throw new Error(`the pool's ${kind} interface has no method ${method}`);
		}
		return f(...args);
	};
	const proxy = new Proxy(actors[LIVE], {
		get: (target, prop, receiver) => {
			if (typeof prop !== 'string' || !METHODS.has(prop)) {
				return Reflect.get(target, prop, receiver);
			}
			return async (...args: unknown[]) => {
				const kind = await poolInterface(agent, canisterId);
				try {
					return await call(kind, prop, args);
				} catch (e: unknown) {
					if (!DECODE_REFUSAL.test(errorText(e))) {
						throw e;
					}
					// The pool may have been upgraded since the interface was read: read it again, once.
					const now = await poolInterface(agent, canisterId, { refresh: true });
					if (now === kind) {
						throw e;
					}
					return call(now, prop, args);
				}
			};
		}
	});
	registry.set(proxy, { agent, canisterId: toPrincipal(canisterId) });
	// The one cast at the dynamic boundary: the proxy answers every method of both recorded interfaces
	// (METHODS), encoding each call with the bindings of the interface the pool publishes, which is what
	// PoolActor declares.
	return proxy as unknown as PoolActor;
};

/// The interface the pool behind a `poolActor` runs; null for any other object (a test double), which is
/// then called exactly as given.
export const poolInterfaceOf = async (ledger: object): Promise<PoolInterfaceKind | null> => {
	const r = registry.get(ledger);
	return r === undefined ? null : await poolInterface(r.agent, r.canisterId);
};

/// Test hook: forget every interface read.
export const forgetPoolInterfaces = (): void => {
	kinds.clear();
};
