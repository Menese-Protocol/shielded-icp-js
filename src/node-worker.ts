// Runs one of the engine's worker modules (prover.worker.js, claim-scan.worker.js) in a Node worker
// thread, unchanged. Used by node.ts only; a browser never loads it. The worker modules expect
// `self.onmessage` / `self.postMessage`; here they are bridged to the thread's port. Messages that
// arrive while the module is still loading are delivered once it is ready.
import { parentPort, workerData } from 'node:worker_threads';

interface Scope {
	self: unknown;
	onmessage: ((event: { data: unknown }) => void) | null;
	postMessage: (message: unknown, transfer?: Transferable[]) => void;
}

const port = parentPort;
if (port === null) {
	throw new Error('node-worker runs only as a worker thread');
}
const { module } = workerData as { module: string };
const scope = globalThis as unknown as Scope;
const queue: unknown[] = [];
let loaded = false;
scope.self = globalThis;
scope.postMessage = (message, transfer) =>
	port.postMessage(message, transfer as Parameters<typeof port.postMessage>[1]);
port.on('message', (data: unknown) => {
	if (loaded) {
		scope.onmessage?.({ data });
	} else {
		queue.push(data);
	}
});
await import(module);
loaded = true;
for (const data of queue.splice(0)) {
	scope.onmessage?.({ data });
}
