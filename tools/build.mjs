// Build the package: TypeScript to dist/ (ES modules + declarations), then the generated files that
// are not TypeScript, copied byte for byte: the recorded candid bindings (pinned by SHA256SUMS) and
// the two wasm modules with their wasm-bindgen glue and declarations (pinned by tools/build-wasm.sh).
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, readFileSync, rmSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const dist = join(root, 'dist');
rmSync(dist, { recursive: true, force: true });

execFileSync(join(root, 'node_modules/.bin/tsc'), ['-p', join(root, 'tsconfig.json')], {
	stdio: 'inherit'
});

for (const f of [
	'zk_ledger.did.js',
	'zk_ledger.did.d.ts',
	'zk_ledger_h.did.js',
	'zk_ledger_h.did.d.ts',
	'zk_ledger_h.types.d.ts'
]) {
	cpSync(join(root, 'src/declarations', f), join(dist, 'declarations', f));
}
cpSync(join(root, 'src/wasm'), join(dist, 'wasm'), { recursive: true });

// The copies are the recorded files: check them against the pins.
const sha = (p) => createHash('sha256').update(readFileSync(p)).digest('hex');
const pins = readFileSync(join(root, 'src/declarations/SHA256SUMS'), 'utf8')
	.split('\n')
	.filter((l) => /^[0-9a-f]{64}\s/.test(l))
	.map((l) => l.split(/\s+/));
for (const [hash, name] of pins) {
	const p = join(dist, 'declarations', name);
	if (existsSync(p) && sha(p) !== hash) {
		throw new Error(`dist/declarations/${name} is not the recorded file`);
	}
}
const wasmPins = readFileSync(join(root, 'WASM-HASHES.txt'), 'utf8')
	.split('\n')
	.filter((l) => /^[0-9a-f]{64}\s/.test(l))
	.map((l) => l.split(/\s+/));
for (const [hash, name] of wasmPins) {
	if (sha(join(dist, name.replace(/^src\//, ''))) !== hash) {
		throw new Error(`dist/${name} is not the recorded module`);
	}
}
console.log(
	`built dist/ (${pins.length} bindings and ${wasmPins.length} wasm modules checked against their pins)`
);
