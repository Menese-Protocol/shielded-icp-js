// Whether an account has turned on private balance: one anonymous query to the directory, so a wallet
// can decide what to show after sign-in without loading the private engine or deriving a vetKey.
// Small on purpose: a wallet shell can import it; the engine loads only for accounts that use it.
import { Actor, HttpAgent, type ActorMethod } from '@icp-sdk/core/agent';
import type { IDL } from '@icp-sdk/core/candid';
import { Principal } from '@icp-sdk/core/principal';
import type { ZkNetwork } from './engine.js';

interface LookupService {
	lookup: ActorMethod<[Principal], [] | [{ shielded_pk: string; enc_pk: string }]>;
}

const directoryIdl: IDL.InterfaceFactory = ({ IDL }) =>
	IDL.Service({
		lookup: IDL.Func(
			[IDL.Principal],
			[IDL.Opt(IDL.Record({ shielded_pk: IDL.Text, enc_pk: IDL.Text }))],
			['query']
		)
	});

// answers already known in this tab, so the shell and the private screen ask the directory once
const known = new Map<string, boolean>();

const key = (network: Pick<ZkNetwork, 'directory'>, principal: string): string =>
	`${network.directory}/${principal}`;

export const isPrivateEnabled = async ({
	network,
	principal
}: {
	network: Pick<ZkNetwork, 'host' | 'directory'>;
	principal: string;
}): Promise<boolean> => {
	const k = key(network, principal);
	const cached = known.get(k);
	if (cached !== undefined) {
		return cached;
	}
	const agent = HttpAgent.createSync({ host: network.host });
	if (network.host.includes('127.0.0.1') || network.host.includes('localhost')) {
		await agent.fetchRootKey();
	}
	const directory = Actor.createActor<LookupService>(directoryIdl, {
		agent,
		canisterId: network.directory
	});
	// anonymous: the question does not tell the network who is asking about this account
	const entry = await directory.lookup(Principal.fromText(principal));
	const enabled = entry.length > 0;
	known.set(k, enabled);
	return enabled;
};

/// Called once the account has registered in this tab, so the next check needs no query.
export const markPrivateEnabled = ({
	network,
	principal
}: {
	network: Pick<ZkNetwork, 'directory'>;
	principal: string;
}): void => {
	known.set(key(network, principal), true);
};
