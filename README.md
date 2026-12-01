# menese-shielded-icp

Private ICP for Internet Computer wallets. A user moves ICP into a private balance, sends it privately to
any principal, and moves it back out. Amounts, balances and who paid whom are never written to any ledger.

- **Make private**: ICP goes into a private balance on the Menese shielded ledger.
- **Send privately**: straight into the recipient's private balance, or, if they have never used one, as a
  claimable payment they pick up at their next sign-in. The sender can take an unclaimed payment back.
- **Move out**: back to the user's own ICP account.
- **Receipts**: either side of a payment can prove that one payment to a third party, and the check needs
  no keys at all.

Proofs are made on the user's device. The account's keys derive from the wallet's own sign-in through
vetKeys, live only in memory, and derive again on any device the user signs in on.

The package is strict TypeScript on `@icp-sdk/core`, built and linted with the same toolchain and
`@dfinity/eslint-config-oisy-wallet` rules as OISY.

## The ledger it talks to

| Canister              | ID                            |
| --------------------- | ----------------------------- |
| shielded ledger (ICP) | `3pwrb-oiaaa-aaaao-bbqba-cai` |
| shielded directory    | `3gv25-yaaaa-aaaao-bbqaq-cai` |
| ICP ledger            | `ryjl3-tyaaa-aaaaa-aaaba-cai` |

Both canisters are controlled by the Menese Privacy SNS (root `cwoow-saaaa-aaaaq-aafiq-cai`); every
change to them is a DAO proposal. Their source, the reproducible builds and the 25-contributor trusted-setup
ceremony are public in
[Menese-Protocol/Shielded-Ledger-Hivemind](https://github.com/Menese-Protocol/Shielded-Ledger-Hivemind) and
[Menese-Protocol/Menese-Private-Swaps](https://github.com/Menese-Protocol/Menese-Private-Swaps).

### Fees

The ledger charges the same fees to every app:

| Action            | Fee                                   |
| ----------------- | ------------------------------------- |
| make private      | free (only the ICP ledger's own fees) |
| private send      | 0.1 ICP                               |
| claimable payment | 0.3 ICP in total, paid by the sender  |
| move out          | ICP network fee + 0.3% of the amount  |

`engine.quote(...)` returns the exact cost of an action before the user confirms it.

## Install

```sh
npm install menese-shielded-icp
```

Peer dependencies: `@icp-sdk/core` (4 or 5) and `@dfinity/vetkeys` 0.4.0. Dependencies: `tweetnacl` and
`@noble/hashes`.

## Use it (Vite)

```ts
import { PrivateEngine, mainnet } from 'menese-shielded-icp';
import ProverWorker from 'menese-shielded-icp/workers/prover?worker';
import ClaimScanWorker from 'menese-shielded-icp/workers/claim-scan?worker';
import proverWasm from 'menese-shielded-icp/wasm/prover.wasm?url';
import claimScanWasm from 'menese-shielded-icp/wasm/claim-scan.wasm?url';

const engine = new PrivateEngine({
	network: mainnet({ keysBase: '/zk-keys' }),
	identity, // the signed-in user's Identity
	workers: { prover: () => new ProverWorker(), claimScan: () => new ClaimScanWorker() },
	wasm: { prover: proverWasm, claimScan: claimScanWasm }
});

await engine.open(); // derive this account's keys (vetKeys)
const lastSeen = await engine.lastSeen(); // this device's last balance, no network call (or null)
const snapshot = await engine.sync(); // private balance, incoming claimable payments, pending sends

await engine.makePrivate({ amountE8s: 100_000_000n, onProgress });
const quote = await engine.quote({ kind: 'send', amountE8s: 50_000_000n, to: recipient });
const { reference } = await engine.sendPrivately({
	to: recipient,
	amountE8s: 50_000_000n,
	onProgress
});
await engine.claim({ paymentId: snapshot.incoming[0].id, onProgress });
// a payment the sender shared the reference of: found without searching every envelope
const found = await engine.findPayment({ reference: '41-42-3' });
if ('payment' in found) await engine.claim({ paymentId: found.payment.id, onProgress });
await engine.moveOut({ amountE8s: 25_000_000n, onProgress });
engine.close();
```

The engine compiles each wasm module once and hands the compiled module to its workers, so nothing
depends on resolving a path inside `node_modules` at run time. The workers are ES modules.

`onProgress` receives `{ step, fraction }` with `step` one of `keys`, `prepare`, `approve`, `prove`,
`submit`, `confirm`: the one-time key download, any note preparation, the ICP allowance, the proof, the
submission and the final sync.

`lastSeen()` gives the private balance this device saw at its last sync, read from the sealed note
cache with no network call, or `null` when none is kept (a new device, an account without a
vetKey-derived cache key). It is for showing, marked as updating, while the first `sync()` runs:
nothing is planned or spent from it, and `snapshot` does not change until a sync lands.

`isPrivateEnabled({ network, principal })` answers with one anonymous query whether an account has a
private balance, without loading the engine.

`findPayment({ reference })` finds a claimable payment by the reference its sender shared, without
the search of every envelope: it opens only the envelopes the reference names, and reads the note log
from the page holding the earliest note on their envelope page (or takes it from the device's copy).
It answers `{ payment }`, ready to claim, or `{ error }` with why there is nothing to claim:
`reference-invalid`, `reference-direct`, `reference-not-found`, `payment-incomplete`,
`payment-settled` or `payment-below-fee`.

### What a returning device reads

With a store (IndexedDB in a browser, `cacheDir` in Node) and a vetKey-derived cache key, the engine
keeps three records on the device, each sealed with that key, bound to the ledger, and checked
against the chain before use; one that does not match is discarded and read again:

- the note cache: the account's own notes and how far the log was scanned for them;
- the claim search's place: how far the envelopes of claimable payments were searched and what was
  found, so the next session searches only envelopes added since;
- a copy of the public note log, in pages of 512 records that never change: the spent set, the
  Merkle tree every proof needs, and the blocks behind claimable payments come from it, so the next
  session reads only the last stored page (to check it) and what follows.

The log is read whole rather than by position on purpose: asking for one note would tell whoever
answers which note the account cares about. The copy keeps that property and removes the cost of
reading it again. Syncs run one at a time; one asked for during another starts when it ends.

Within a sync, the claim search reads the envelope log, at most 8 pages at once and at fixed page
places (never starting at where the device got to), while the note log is read; only its last step,
checking what it found against the note log, waits for the notes. The note search takes its records
from the copy of the log instead of reading the same pages a second time, and opens each note's
envelope with the platform's own X25519 (Web Crypto) where it has it, with tweetnacl's result for any
key Web Crypto refuses and on platforms without it. Filing the account's birthday in the directory
runs beside the sync and does not hold the balance back; a filing that fails only costs a later device
a longer first read.

### What a new device reads

A pool that keeps tree checkpoints (`note_tree_checkpoint`: the note tree's frontier for each page of
512 notes) lets a device start its copy of the log at the account's birthday instead of at the first
page. The note scan already reads from the birthday, and every note the account owns, and every spend
of one, is at or after it. The copy takes the pool's checkpoint whose tree holds at most that many
notes, reads from that checkpoint's page to the tip, and gives proofs the checkpoint and the leaves
after it. It uses a checkpoint only when the root that checkpoint gives with those leaves equals the
root the chain's latest block records; otherwise, or on a pool without checkpoints, it reads the whole
log as before.

- An account's first device has no birthday yet (the directory holds none until its first scan), so it
  reads the whole log; a later device recovers the birthday and starts at the checkpoint for it.
- A claimable payment sent before the account's birthday, found by the claim search, lowers the copy
  to the first page, not to the payment's page: the search reads every envelope, and a read starting
  at the payment's page would point at it. A payment found by its reference lowers the copy only to
  the page that lookup reads from anyway.
- `engine.logStart` is the first note position the copy holds for proofs: 0 for the whole log.

### Signing out

The engine keeps two IndexedDB databases on the device: the note cache, the claim search's place and
the copy of the note log (sealed with a key derived from the account's vetKey), and the proving-key
cache (public bytes). Neither holds a secret, but
either shows that the device has used a private balance. A wallet that clears its storage on
sign-out calls `clearLocalData()` as well (after `engine.close()`).

### Content Security Policy

The page needs `'wasm-unsafe-eval'` in `script-src`, workers from `'self'`, and `connect-src` to
`https://icp-api.io` and wherever the proving keys are served.

### Serving the proving keys

Proofs need the ceremony's proving keys (8.9 MB, downloaded once per device and cached in IndexedDB).
Prepare them for serving from the ledger repository's `ceremony-launch-p14/final/`:

```sh
npx shielded-icp-split-keys <ledger repo>/ceremony-launch-p14/final static/zk-keys
```

The tool checks every file against the ceremony manifest and splits the large key into 1 MiB parts. The
client checks them again before use, against the manifest and against the verifying keys the ledger
certifies on chain. A changed or substituted key is refused, whoever serves it.

## Security model

- **Keys.** The spend and note-opening keys derive from a vetKey bound to the user's principal. The
  browser verifies the vetKey against a key it derives itself from the IC's master public key and the
  directory's canister id, so a directory reporting another key is refused. Nothing secret is written
  to storage. The note cache is sealed with a vetKey-derived key.
- **What leaves the device.** Private transfers are submitted from a fresh one-time identity each time,
  so the user's principal never appears on them. Address lookups, log reads and tree checkpoint queries
  are anonymous, and log reads read whole pages. Only "make private" and "move out" are signed by the user, because the ICP ledger records
  those transfers anyway.
- **Proving keys.** They are bound to the ledger's certified verifying-key anchor (see above). The ledger
  refuses to prove against keys that are not frozen.
- **Interface upgrades.** The client reads the interface the pool publishes (certified metadata) and
  encodes each call for it, and refuses a pool whose interface it does not know.

## Verify this package

```sh
npm ci
npm run check            # strict TypeScript
npm run lint             # @dfinity/eslint-config-oisy-wallet
npm test                 # unit tests, including values computed by the ledger's own ProofGate.mo
npm run test:planted     # each guarded rule broken on purpose; the named test must fail every time
npm run build            # dist/, with the bindings and wasm checked against their recorded hashes
```

The two wasm modules rebuild byte for byte from source with `tools/build-wasm.sh <ledger repo>` (pinned
Rust 1.95.0, wasm-pack 0.13.1, wasm-opt 123). Their hashes are in `WASM-HASHES.txt`.

`npm run test:acceptance` runs the package, built, against the real ledger and directory modules on
PocketIC: make private, private send, claimable send and claim, receipts and move out, with exact
balances and the pool's books after every step, across the pool's interface upgrades. It needs the
module files and the `MENESE_SDK_REPO` checkout named at the top of `test/pocketic/acceptance.mts`.

## License

MIT. Built by the Menese DeFi Team.
