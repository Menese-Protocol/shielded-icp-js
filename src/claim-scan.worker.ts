// One claim-scan worker (claim-scan.ts).
// Holds the recipient's vetKey inside a claim-scan-wasm Scanner and answers scan requests with the
// indices of envelopes that open, each fully verified (claim-scan-wasm/src/lib.rs).
import { initSync, Scanner } from './wasm/claim-scan/claim_scan_wasm.js';
import { errorMessage, type ClaimScanRequest, type ClaimScanResponse } from './worker-protocol.js';

interface WorkerScope {
	onmessage: ((event: MessageEvent<ClaimScanRequest>) => void) | null;
	postMessage(message: ClaimScanResponse): void;
}
const scope = globalThis as unknown as WorkerScope;

let scanner: Scanner | null = null;

scope.onmessage = (event) => {
	const msg = event.data;
	try {
		if (msg.type === 'init') {
			initSync({ module: msg.wasm });
			scanner = new Scanner(new Uint8Array(msg.vetKey));
			scope.postMessage({ type: 'ready' });
		} else {
			if (scanner === null) {
				throw new Error('claim scanner not started');
			}
			const found = Array.from(scanner.scan(new Uint8Array(msg.envelopes)));
			scope.postMessage({ type: 'result', id: msg.id, found });
		}
	} catch (error: unknown) {
		scope.postMessage({ type: 'error', id: 'id' in msg ? msg.id : -1, error: errorMessage(error) });
	}
};
