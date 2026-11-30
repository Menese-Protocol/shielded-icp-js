// The prover, off the main thread.
//
// A Groth16 proof takes seconds of solid CPU; on a phone, run on the main thread it freezes the
// screen and the browser may kill the page. This worker owns its own instance of the prover wasm and
// the proving keys (sent once, already verified by keyset.ts against the ledger's certified
// anchor), and answers prove requests. Witnesses (note secrets) cross only this in-device channel.
//
// The engine starts it with { type: "init", wasm } (the compiled module it already holds), so the
// worker never has to locate the wasm itself; that is what keeps it working inside any bundler.
import init, { prove_deposit, prove_transfer } from './wasm/prover/pool_prover_wasm.js';
import { errorMessage, type ProverRequest, type ProverResponse } from './worker-protocol.js';

interface WorkerScope {
	onmessage: ((event: MessageEvent<ProverRequest>) => void) | null;
	postMessage(message: ProverResponse): void;
}
const scope = globalThis as unknown as WorkerScope;

let keys: { transfer: Uint8Array; deposit: Uint8Array } | null = null;
let ready: Promise<unknown> | null = null;

const handle = async (msg: ProverRequest): Promise<void> => {
	if (msg.type === 'init') {
		ready ??= init(msg.wasm === undefined ? undefined : { module_or_path: msg.wasm });
		await ready;
		scope.postMessage({ type: 'ready' });
		return;
	}
	if (ready === null) {
		throw new Error('prover worker not started');
	}
	await ready;
	if (msg.type === 'keys') {
		keys = { transfer: new Uint8Array(msg.transfer), deposit: new Uint8Array(msg.deposit) };
		scope.postMessage({ type: 'keys-ready' });
		return;
	}
	if (keys === null) {
		throw new Error('proving keys not loaded');
	}
	let out: string;
	if (msg.type === 'prove_deposit') {
		const [value, pk, rho, rcm] = msg.args;
		out = prove_deposit(keys.deposit, BigInt(value), pk, rho, rcm);
	} else {
		out = prove_transfer(keys.transfer, msg.args[0]);
	}
	scope.postMessage({ type: 'result', id: msg.id, out });
};

scope.onmessage = (event) => {
	const msg = event.data;
	handle(msg).catch((error: unknown) => {
		scope.postMessage({
			type: 'error',
			id: 'id' in msg ? msg.id : undefined,
			error: errorMessage(error)
		});
	});
};
