# Developer guide

## Local setup

Node 24. `.nvmrc` pins `24` and `package.json` sets `engines.node` to
`>=24.0.0`; CI (`.github/workflows/ci.yml`) uses `node-version: 24`. The Soroban
contract needs Rust (stable, `wasm32v1-none`) and stellar-cli v30 — the toolchain
pinned in `rust-toolchain.toml` is installed by `rustup` on first use.

```bash
git clone https://github.com/Oyinkans0la12/splitstream-actions
cd splitstream-actions
npm install
rustup target add wasm32v1-none   # already declared in rust-toolchain.toml
```

| Command | Does |
|---|---|
| `npm run typecheck` | `tsc --noEmit`. |
| `npm test` | `vitest run` — all unit tests. |
| `npm run test:watch` | vitest in watch mode. |
| `npm run test:integration` | `vitest run test/relay.integration.test.ts` — gated, see below. |
| `npm run verify:manifest` | Validate `manifests/cycle-<id>.json` (version, shape) and re-derive each Merkle root; exits non-zero on missing, malformed, unsupported, or mismatched manifests. Pass a cycle id or path to check one file. |
| `npm run scan` | Malware scan of the checkout; exits 1 on high/critical findings. On pull requests CI passes `--incremental --base <PR base SHA> --head <PR head SHA>` so only changed files are scanned. Pass `-- --format json` to print a JSON report (`{ version, total, blocking, findings, symlinks? }`, each finding with `file`, `line`, `rule`, `severity`, `message`) to stdout, and/or `-- --output <path>` to write that report to a file. |
| `npm run build` | `ncc build src/index.ts -o dist` plus the `dist/scan` and `dist/verify-manifest` CLI bundles. |
| `npm run check` | `typecheck` + `test` + `build`. This is exactly what the Node CI job runs on every push and PR to `main`. |
| `cargo test --workspace` | Contract unit tests, including the cross-language Merkle golden fixture. |
| `cargo fmt --all -- --check` | Rust formatting gate. |
| `cargo clippy --workspace --all-targets -- -D warnings` | Rust lint gate. |
| `stellar contract build --package splitstream-vault` | The deployable wasm, `target/wasm32v1-none/release/splitstream_vault.wasm`. |

`dist/` is deliberately not gitignored, because `action.yml` runs `dist/index.js`
(`using: node24`, `main: dist/index.js`) and `uses: ./` resolves there. **Any
change under `src/` needs a rebuilt bundle committed with it** — run
`npm run build` (or `npm run check`) and commit `dist/` in the same commit.

Layout:

```
src/index.ts                   orchestrator (inputs -> pipeline -> relay)
src/registry.ts                loads + validates splitstream.yml
src/ingest.ts                  Octokit: merged PRs + closing refs (no label reading)
src/counts.ts                  distinct closed issues per contributor
src/manifest.ts                floor payout formula + dust remainder + manifest format/version
                               + overwrite guard for committed manifests
src/merkle.ts                  leaf XDR hashing + sorted-pair tree + proofs
src/verify-manifest.ts         manifest verification logic + CLI runner
src/verify-manifest-cli.ts     standalone verify:manifest entrypoint
src/relay.ts                   Soroban RPC: cycle query, build/sign/submit/confirm
src/scanner.ts                 malware scanner: rules, suppression markers, tree/history walk, symlink reports
src/incremental.ts             incremental diff scanning: git diff scope, path normalisation, safe fallback
src/scan-cli.ts                scan CLI entrypoint (full-tree or incremental, JSON/SARIF output)
schemas/splitstream.schema.ts  the zod registry schema
schemas/distribution-manifest.schema.json  JSON Schema for distribution manifests
test/fixtures/manifest.validation-vectors.json  shared valid/invalid manifest fixture vectors (#104)
Cargo.toml                     Rust workspace root
contracts/vault/src/           the Soroban vault (lib, storage, merkle, claims)
contracts/vault/src/test.rs    Rust tests incl. the shared golden Merkle fixture
```

Unit suites cover `registry`, `counts`, `manifest` (including the shared
validation vectors in `test/manifest-vectors.test.ts`), `merkle` (golden + a
measured 10k-leaf scale guard), and `ingest`. `test/relay.test.ts` and
`test/relay-simulate.test.ts` cover the relay's failure paths and dry-run
against stubbed RPC servers: a `FAILED` transaction names its ledger, a missing
relay account says to fund it, any `get_cycle_info` reply that is not a valid
`CycleInfo` map throws, and `simulateCycleRoot` simulates `post_cycle_root`
without ever submitting. `test/relay.integration.test.ts` also holds always-on
unit blocks — the oracle self-verification check, the root ScVal pin, the relay
fee cap, and `parseCycleInfo` — which run under plain `npm test`; only the
testnet blocks in that file are gated.

## Running the malware scanner locally

`npm run scan` (after `npm run scan:build`) scans the working tree. Extra flags:

| Flag | Effect |
| --- | --- |
| `--history` | Also scans every line ever added in git history (all refs), so a secret committed and later deleted is still reported, tagged with the commit that introduced it. |
| `--history=<range>` | Limits the history scan to a `git log` revision range, e.g. `main..HEAD`. |
| `--sarif <file>` | Writes findings as SARIF 2.1.0. Upload it with `github/codeql-action/upload-sarif` to show findings as code-scanning alerts on pull requests. |
| `--incremental` | Scans only the files changed between `--base` and `--head` (default `HEAD`) instead of the whole tree. Requires `--base`. |
| `--base <rev>` | Base revision for incremental mode — for a pull request, the PR base SHA. The diff uses the merge base of `--base` and `--head`. |
| `--head <rev>` | Head revision for incremental mode (default `HEAD`). |

Example: `npm run scan -- --history --sarif scan.sarif`.

Incremental example: `npm run scan -- --incremental --base origin/main --head HEAD`.

Incremental mode scans added, modified, renamed, and copied files at their
current path and never reads deleted files. Paths are normalized and must stay
inside the repository. If the base commit, head commit, or merge base is
missing (shallow clone, unfetched branch, unrelated history), the scanner logs
why and falls back to a full-tree scan; an empty diff is a valid no-op. The
mode uses only git diff metadata, never issue labels or points.

Symlinks are reported in both modes, never followed: each report carries the
link path, its raw target, the resolved repository-relative path, a scope
(`internal`, `external`, `unresolved`), and a `broken` flag. External targets
are medium-severity warnings; they are never read or scanned.

A committed `.npmrc` whose registry points at a host outside
`registry.npmjs.org`, `registry.yarnpkg.com`, and `npm.pkg.github.com` is a
high-severity finding. Long high-entropy strings are medium-severity
warnings.

## Verifying the Merkle implementation

This is the check that matters most: `src/merkle.ts` must produce the same bytes
as splitstream-core's Rust `merkle::leaf_hash` and `hash_pair`. If it drifts,
every root this repo relays is unclaimable.

`test/fixtures/merkle.golden.json` pins:

- the 64-byte leaf pre-image (`leaf.leafPayloadHex`) and the leaf hash
  (`leaf.leafHex`) for one `(address, amount)` pair;
- a 3-leaf root (`tree3.rootHex`, exercises odd-node promotion) and a 4-leaf
  root (`tree4.rootHex`).

`test/merkle.test.ts` asserts all of these, plus that the i128 encoding matches
the Rust SDK's `nativeToScVal` for amounts up to `2^127 - 1` and down to
`-2^127`. `test/fixtures/merkle.i128-boundaries.json` pins leaf pre-images and
hashes for zero, negatives, `i128` minimum/maximum, and both hi-word boundaries;
the suite re-derives those bytes by hand (without `scvI128`) as well. Proof
generation is covered too: every leaf of the 3- and 4-leaf trees must fold back
to the pinned root, with directions matching the sorted-pair order.

`contracts/vault/src/test.rs` asserts the same three golden values directly
against `merkle::leaf_hash` / `hash_pair`, so the TypeScript producer and the
Soroban verifier are pinned to one fixture.

Procedure after any change to `src/merkle.ts`, to
`contracts/vault/src/merkle.rs`, or to splitstream-core's `merkle.rs`:

1. Regenerate all four values on the Rust side first (`contracts/vault/src/test.rs`,
   authoritative), then on the TypeScript side (`src/merkle.ts`). The runnable
   Rust snippet, the Node command, and the full step list are in
   [CONTRIBUTING.md](../CONTRIBUTING.md#regenerating-the-fixture).
2. Compare the two outputs and the fixture. The last recorded cross-check, on
   **2026-09-10** against `Oyinkans0la12/splitstream-core@main` (soroban-sdk
   27.0.6), matched all three: leaf `e89c8b63…33c206`, `tree3`
   `42cb7efa…0663f94f`, `tree4` `b9f5a8ae…36197b24`.
3. If the Rust value differs, **fix `src/merkle.ts` first.** Update
   `test/fixtures/merkle.golden.json` and the Rust constants in
   `contracts/vault/src/test.rs` only once both implementations agree, in the
   same commit, and record the new values there too. Never re-pin the fixture to
   make a failing test pass — the fixture is pinned to the contract's
   implementation, not this repo's.

`splitstream-core`'s `merkle.rs` is frozen; treat any change to it as a breaking
protocol change and re-run this cross-check before trusting a relayed root.

### Scale guard (10k leaves)

`test/merkle.test.ts` builds a 10,000-leaf tree and pins three things: the
wall-clock build time (measured, generous 3s budget so CI noise cannot flake),
the level shape (each level must be exactly `ceil(prev / 2)`), and the hash
work (`hashCount` on the returned tree must be exactly `2n - 1`). Together they
catch accidental quadratic behavior — a pairing loop that re-processes a level
breaks the level shape and inflates `hashCount`; a pathological comparator
blows the time budget. `buildMerkleRoot()` decodes each public key exactly once
before sorting, never inside the comparator.

## Gated integration tests (testnet)

`test/relay.integration.test.ts` runs its testnet blocks only when every gate is
set:

| Env var | Value |
|---|---|
| `RUN_RELAY_INTEGRATION` | `1` — required for the read-only suite |
| `SOROBAN_RPC_URL` | e.g. `https://soroban-testnet.stellar.org` |
| `SPLITSTREAM_VAULT_CONTRACT` | a deployed `C...` vault contract |
| `ORACLE_SECRET_KEY` | a funded `S...` relay keypair |
| `RUN_RELAY_SUBMIT` | `1` — additionally required for the state-changing submit test |

```bash
RUN_RELAY_INTEGRATION=1 \
SOROBAN_RPC_URL=https://soroban-testnet.stellar.org \
SPLITSTREAM_VAULT_CONTRACT=C... \
ORACLE_SECRET_KEY=S... \
npm run test:integration
```

- **Read-only** (`RUN_RELAY_INTEGRATION=1`): `queryCycleInfo` against cycle 0
  (a `None` reply for a never-posted cycle is a valid result and passes) and
  `ledgerCloseTime` against the latest ledger.
- **Submit** (`RUN_RELAY_SUBMIT=1`): posts a real `post_cycle_root` with cycle id
  `999999`, a 32-byte root of `0xab`, and `totalAmount = 1`. The absurd cycle id
  keeps it from colliding with a real cycle, but it is still a real state change
  — run it only against a throwaway vault and a throwaway keypair, never the
  treasury vault or the production oracle secret.

### The manual `integration-check.yml` workflow

`.github/workflows/integration-check.yml` runs the gated suite on demand:
**`workflow_dispatch` only**, never on a schedule and never on push. It takes
one input, `run_submit` (boolean, default `false`), sets
`RUN_RELAY_INTEGRATION=1`, passes `run_submit` through as `RUN_RELAY_SUBMIT`,
supplies `SOROBAN_RPC_URL` and `SPLITSTREAM_VAULT_CONTRACT` from repository
variables and `ORACLE_SECRET_KEY` from a repository secret, and runs
`npm run test:integration`.

It starts with a gate check that fails the run when any of those three is unset.
Without it, unmet gates mean every test skips and the job reports green having
verified nothing.

It is separate from `cycle-close.yml` on purpose. That workflow is the real
cycle close: it runs on the sprint boundary, relays to the production vault, and
cannot be made conditional on a flag, because closing the cycle is the whole
point of the schedule. The integration check is never scheduled, is read-only
unless `run_submit` is set, and is pointed at a throwaway vault — so running it
costs nothing and cannot move treasury funds.
