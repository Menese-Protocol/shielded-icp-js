// Planted faults: each is one exact edit to a copy of src/ (with test/ beside it), and each must be caught by
// the named unit test (that test fails, the run fails). The unedited copy runs first as the control and must
// pass in full. The first four are the privacy SDK's, at the same sites; the others guard the claim scan's record, one-at-a-time syncs and the reference lookup's log range, the device's copy of the log, and its start at a pool's tree checkpoint.
//
//   node test/planted-faults.mjs
import { spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const FAULTS = [
	{
		id: 'classifier-swapped',
		what: "the classifier's two patterns swapped",
		file: 'pool-interface.ts',
		from: '\tif (HARDENING_SIG.test(text)) {\n\t\treturn HARDENING;\n\t}\n\tif (LIVE_SIG.test(text)) {\n\t\treturn LIVE;\n\t}',
		to: '\tif (HARDENING_SIG.test(text)) {\n\t\treturn LIVE;\n\t}\n\tif (LIVE_SIG.test(text)) {\n\t\treturn HARDENING;\n\t}',
		caughtBy: [
			"classifyCandid > today's pools → the live bindings",
			'classifyCandid > the hardening release → its bindings'
		]
	},
	{
		id: 'h-declaration-nat',
		what: 'one hardening declaration put back to nat (detection_stream)',
		file: 'declarations/zk_ledger_h.did.js',
		from: "'detection_stream' : IDL.Func(\n        [IDL.Nat64, IDL.Nat64],",
		to: "'detection_stream' : IDL.Func(\n        [IDL.Nat, IDL.Nat],",
		caughtBy: [
			'pool bindings > the hardening bindings and their source are the recorded files',
			'pool bindings > the hardening bindings take nat64 where the release changed nat, and the live bindings take nat'
		]
	},
	{
		id: 'digest-field-left-out',
		what: 'one field left out of the transfer digest (v_pub_out)',
		file: 'proof-work.ts',
		from: '\tw.u64(a.fee).u64(a.v_pub_out);',
		to: '\tw.u64(a.fee);',
		caughtBy: [
			"proof gate: the pool's own answers > transfer digests (no recipient, recipient without and with subaccount, envelope present and absent)"
		]
	},
	{
		id: 'resend-after-other-answer',
		what: 'the resend allowed after an answer other than REJECT:work or an inspect refusal',
		file: 'proof-work.ts',
		from: '\t\tif (!(attempt === 0 && workRefused(res))) {',
		to: "\t\tif (!(attempt === 0 && res?.outcome !== 'ACCEPT')) {",
		caughtBy: [
			'sendWithWork on a hardening pool > REJECT:pairing-check: returned as it is, never sent again'
		]
	},
	{
		id: 'claims-anchor-unchecked',
		what: "the claim scan's record trusted without its anchor (the envelope below its cursor)",
		file: 'claims.ts',
		from: '\tif ((await claimsAnchor({ anon, cursor: record.cursor })) !== record.anchor) {',
		to: '\tif (false) {',
		caughtBy: [
			'syncClaims > scans from the first envelope when another envelope sits below the cursor (another log)'
		]
	},
	{
		id: 'claims-record-ignored',
		what: "the claim scan's record never read, so every session scans from the first envelope",
		file: 'claims.ts',
		from: '\tconst start = known ?? (await loadClaimsCache({ account, store })) ?? { cursor: 0, claims: [] };',
		to: '\tconst start = known ?? { cursor: 0, claims: [] };',
		caughtBy: [
			'syncClaims > scans every envelope on a new device, then only those added since in the next session'
		]
	},
	{
		id: 'syncs-overlap',
		what: 'a sync started while another runs, so both scan from the same place',
		file: 'engine.ts',
		from: 'const next = this.syncing.catch(() => undefined).then(() => this.syncOnce({ onScan }));',
		to: 'const next = this.syncOnce({ onScan });',
		caughtBy: [
			'PrivateEngine.sync > starts a sync asked for during another only when that one ends'
		]
	},
	{
		id: 'reference-log-from-latest',
		what: "a reference lookup's log read started at the latest note's page, which narrows it to the payment",
		file: 'claims.ts',
		from: 'Math.floor(Math.min(...notePositions) / BLOCKS_PER_PAGE) * BLOCKS_PER_PAGE',
		to: 'Math.floor(Math.max(...notePositions) / BLOCKS_PER_PAGE) * BLOCKS_PER_PAGE',
		caughtBy: [
			'referenceLogFrom > starts at that page even when the payment sits pages later (the range does not narrow it)'
		]
	},
	{
		id: 'log-copy-unchecked',
		what: "the device's copy of the log used without checking its last page against the chain",
		file: 'log-mirror.ts',
		from: 'sameCompact({ a: compactOf({ page: last.page, records: check }), b: last })',
		to: 'true',
		caughtBy: [
			'log mirror > reads from the first page when the stored copy is not the chain any more'
		]
	},
	{
		id: 'log-copy-never-stored',
		what: 'no page of the log kept on the device, so every session reads it from the first page',
		file: 'log-mirror.ts',
		from: 'const complete = Math.floor(cursorOf() / BLOCKS_PER_PAGE);',
		to: 'const complete = 0;',
		caughtBy: [
			'log mirror > a new device reads every page; the next session reads only the last stored page and what follows'
		]
	},
	{
		id: 'checkpoint-unchecked',
		what: "a pool's tree checkpoint used without checking the root it gives against the chain's",
		file: 'log-mirror.ts',
		from: 'return rootFrom({ start: s, leaves: leaves.slice(s.next_index - base()) }) === lastRoot;',
		to: 'return true;',
		caughtBy: [
			"log mirror from a tree checkpoint > a checkpoint whose root is not the chain's is not used: the whole log is read",
			'log mirror from a tree checkpoint > a stored start that no longer checks is discarded with the copy'
		]
	},
	{
		id: 'checkpoint-page-after-its-last-note',
		what: "the copy started at the checkpoint's own page, without the block whose root the checkpoint ends at",
		file: 'log-mirror.ts',
		from: 'start === null ? 0 : Math.floor((start.next_index - 1) / BLOCKS_PER_PAGE);',
		to: 'start === null ? 0 : Math.floor(start.next_index / BLOCKS_PER_PAGE);',
		caughtBy: [
			'log mirror from a tree checkpoint > a checkpoint on a page boundary keeps the page before it, whose last block it is checked with'
		]
	},
	{
		id: 'checkpoint-past-the-position',
		what: "the page's checkpoint taken even when its tree already holds notes past the position asked",
		file: 'log-mirror.ts',
		from: 'if (c === null || c.next_index <= position) {',
		to: 'if (c === null || c.next_index > 0) {',
		caughtBy: [
			"log mirror from a tree checkpoint > a birthday before its page's checkpoint takes the checkpoint of the page below"
		]
	},
	{
		id: 'lowered-spends-not-recorded-first',
		what: 'a nullifier in the pages put below the start not recorded at its first position',
		file: 'log-mirror.ts',
		from: '\t\t\t\t\tseen.add(nf);\n\t\t\t\t\tspentAt.set(nf, r.position);',
		to: '\t\t\t\t\tseen.add(nf);',
		caughtBy: [
			'log mirror from a tree checkpoint > a lower position reads only the pages below the start, and the device keeps them'
		]
	},
	{
		id: 'stored-start-dropped',
		what: "the stored copy's checkpoint dropped when the copy is loaded",
		file: 'log-mirror.ts',
		from: '({ start } = copy);',
		to: 'start = null;',
		caughtBy: [
			'log mirror from a tree checkpoint > the next session reads only the last stored page and what follows, and keeps the start'
		]
	},
	{
		id: 'spend-below-start-not-lowered',
		what: "a spend of a note below the copy's start proven without lowering the copy",
		file: 'wallet.ts',
		from: '\t\tawait actors.log.cover(0);\n\t\ttree = actors.log.tree();',
		to: '\t\ttree = actors.log.tree();',
		caughtBy: [
			'log mirror from a tree checkpoint > a spend is proven from the checkpoint at absolute positions; a note below it lowers the copy to the first page'
		]
	},
	{
		id: 'payment-block-lowers-to-its-page',
		what: "a payment's block below the copy's start lowers the copy to that block's page (which would point at it)",
		file: 'claims.ts',
		from: '\t\t\tawait log.cover(0);',
		to: '\t\t\tawait log.cover(position);',
		caughtBy: [
			"log mirror from a tree checkpoint > a payment's block below the copy's start lowers the copy to the first page, never to the block's page"
		]
	}
];

const run = (dir) => {
	const out = join(dir, 'vitest.json');
	const r = spawnSync(
		'npx',
		[
			'vitest',
			'run',
			'--reporter=json',
			`--outputFile=${out}`,
			'--root',
			dir,
			'--config',
			join(root, 'vitest.config.ts')
		],
		{ cwd: root, encoding: 'utf8', env: { ...process.env, UV_THREADPOOL_SIZE: '2' } }
	);
	const report = JSON.parse(readFileSync(out, 'utf8'));
	const failed = report.testResults.flatMap((f) =>
		f.assertionResults
			.filter((a) => a.status === 'failed')
			.map((a) => [...a.ancestorTitles, a.title].join(' > '))
	);
	return { status: r.status, total: report.numTotalTests, passed: report.numPassedTests, failed };
};

const base = join(root, '.planted');
rmSync(base, { recursive: true, force: true });
let bad = 0;
// a copy keeps the layout: <copy>/src and <copy>/test (the tests import ../../src)
const copy = (id) => {
	const dir = join(base, id);
	mkdirSync(dir, { recursive: true });
	cpSync(join(root, 'src'), join(dir, 'src'), { recursive: true });
	cpSync(join(root, 'test'), join(dir, 'test'), { recursive: true });
	return dir;
};
const control = run(copy('control'));
console.log(`control: ${control.passed}/${control.total} passed, exit ${control.status}`);
if (control.status !== 0 || control.failed.length > 0 || control.total === 0) {
	console.log(`FAIL: the unedited copy does not pass: ${control.failed.join('; ')}`);
	process.exit(1);
}
for (const f of FAULTS) {
	const dir = copy(f.id);
	const file = join(dir, 'src', f.file);
	const text = readFileSync(file, 'utf8');
	const n = text.split(f.from).length - 1;
	if (n !== 1) {
		console.log(`FAIL ${f.id}: the edit's text occurs ${n} times in ${f.file}`);
		bad++;
	} else {
		writeFileSync(file, text.replace(f.from, f.to));
		const r = run(dir);
		const missed = f.caughtBy.filter((t) => !r.failed.includes(t));
		const caught = r.status !== 0 && missed.length === 0;
		console.log(
			`${caught ? 'caught' : 'MISSED'} ${f.id} (${f.what}): exit ${r.status}; failed: ${r.failed.join('; ') || 'none'}`
		);
		if (!caught) {
			console.log(`  expected to fail: ${missed.join('; ')}`);
			bad++;
		}
	}
}
rmSync(base, { recursive: true, force: true });
console.log(
	bad ? `PLANTED FAULTS: ${bad} not caught` : `PLANTED FAULTS: all ${FAULTS.length} caught`
);
process.exit(bad ? 1 : 0);
