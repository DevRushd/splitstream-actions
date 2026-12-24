<p align="center">
  <img src="assets/splitstream-banner.svg" alt="SplitStream banner" width="700" />
</p>

# SplitStream Actions

**Closes a contributor sprint cycle and puts contributor payouts on-chain — computed from GitHub, relayed to Stellar, in one workflow run.**

![CI](https://github.com/Oyinkans0la12/splitstream-actions/actions/workflows/ci.yml/badge.svg)
![Node](https://img.shields.io/badge/node-24-green)
![Network](https://img.shields.io/badge/network-testnet-orange)
![License](https://img.shields.io/github/license/Oyinkans0la12/splitstream-actions)

[Docs](https://splitstream-labs.github.io/splitstream-core/) · [Testnet Explorer](https://stellar.expert/explorer/testnet/contract/CCC2LP2LOYZOLA2JW4C4K7JMR3TRJZIKHDSQYSFJ3R3MCDJLVBT3PZOC) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

For a maintainer, one run of this action does the whole weekly close-out. It
crawls the merged PRs from the cycle window across every repo in your registry,
counts the issues each contributor closed, computes each contributor's share of
the cycle pool with a frozen integer-only formula, writes the result as a
distribution manifest committed to the repo as an audit trail, and relays the
Merkle root of those payouts to the deployed [splitstream-core] contract.

It runs as a GitHub Action on the contributor sprint boundary (weekly schedule) or
manually. **The Action never holds funds** — it only computes and relays. The
pool sits in the Soroban vault contract shipped in
[`contracts/vault/`](contracts/vault/), and contributors claim their share
against the root with [splitstream-sdk-cli].

> Org-level settlement: an open-source team's approved work is often spread across
> several repos under the same org (core contracts + app + tooling). SplitStream
> settles at the org/treasury level — issues closed in **every repo listed in
> `splitstream.yml`** are summed per contributor before shares are computed.

> **Part of SplitStream** — this repo is self-contained on the Soroban side: it
> contains the GitHub→chain bridge (the Action) **and** a deployable Soroban
> vault contract ([`contracts/vault/`](contracts/vault/)) that speaks the same
> `post_cycle_root` / `get_cycle_info` ABI the relay targets. The full-featured
> treasury contract with fixed splits, vesting and sweeps lives in
> [splitstream-core]; [splitstream-sdk-cli] is the client SDK and CLI that reads
> the manifests this action writes.

---

## Quick start

Three things must exist in the repo that runs the cycle:

1. **A registry** at `.github/splitstream.yml`. This file **must exist in the
   repo running the action** — it is read from the job's working directory
   (`config_path` defaults to `.github/splitstream.yml`), not from any of the
   repos it lists. If it is missing, the run fails validation before doing
   anything else. This is the most common setup mistake; see
   [Configuration](#configuration--githubsplitstreamyml) for the shape.
2. **The workflow**, invoking this action with a pool amount.
3. **Secrets and variables** — `ORACLE_SECRET_KEY` (a repository **secret**) and,
   for scheduled runs, `CYCLE_POOL_AMOUNT` (a repository **variable**).

```yaml
- uses: actions/checkout@v4
- uses: Oyinkans0la12/splitstream-actions@main
  with:
    cycle_pool_amount: ${{ vars.CYCLE_POOL_AMOUNT }}   # required; stroops, as a string
    cycle_id: ${{ vars.CYCLE_ID }}                     # only needed for cycle 0
  env:
    GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
    ORACLE_SECRET_KEY: ${{ secrets.ORACLE_SECRET_KEY }} # required unless dry_run
```

The working example is this repo's own
[`.github/workflows/cycle-close.yml`](.github/workflows/cycle-close.yml):
weekly `schedule` plus `workflow_dispatch`, with `CYCLE_POOL_AMOUNT` and
`CYCLE_ID` read from repository variables on the scheduled path. Set
`CYCLE_POOL_AMOUNT` under Settings → Secrets and variables → Actions → Variables
**before** the first scheduled run, or the run has no pool to distribute.

Pass `dry_run: true` for a first run — it computes the manifest, dust remainder
and Merkle root while skipping every ledger query and the relay.

For a local token-based dry run that keeps the manifest outside the checkout,
see [Running a local dry run](docs/local-dry-run.md). The complete
`.github/splitstream.yml` field reference is in
[Registry reference](docs/registry-reference.md).

## The count-based payout rule

The single most important behavioural fact about this action. It is frozen, and
it is the exact rule [splitstream-sdk-cli] mirrors when it re-simulates a cycle.

**Any issue closed via a merged PR containing a recognized closing keyword
(`Closes #N` / `Fixes #N` / `Resolves #N`, case-insensitive) in one of the
tracked repos, inside the cycle window.** That is the whole rule.

- **No label of any kind is read.** Complexity, type, size and `points:*` labels
  are informational only and play no part in payout math.
- Every qualifying issue counts equally — **one issue, one share** of the pool
  denominator. Nothing weights an issue by difficulty.
- Each distinct issue closed by a contributor's PRs increments their count
  exactly once, and counts are summed across every repo in the registry before
  shares are computed. GitHub handles are matched case-insensitively: mixed-case
  spellings of a handle aggregate into one contributor, emitted under the
  registry's canonical casing (registered) or the first-seen login casing
  (unregistered).
- An issue closed, reopened, and closed again within the same cycle counts
  once — credited to the first merged PR that closed it. Issues that are still
  open at cycle end (never closed by a merged PR with a closing keyword in the
  window) never enter the counts.
- If the same issue is referenced as closed by PRs from different authors, the
  Action emits a warning naming the issue and the claiming PRs for review —
  competing claims can inflate the denominator and are never resolved silently.
- Credit is attributed to the **PR author** (the PR closes the issue, the PR
  author did the work), not the issue author. PR authors missing from the
  registry are never paid; they are reported loudly so they can be added before
  the next cycle. The full list is also emitted as structured output
  (`unregistered_contributors` — a sorted JSON array of `{ github, issues,
  repos[] }`) and added to the job summary, alongside the existing warning
  logs.
- **A revert PR never un-counts.** If a merged PR's work is later reverted, the
  issues it closed stay counted — counts record close events inside the window,
  a revert does not reopen the issue, and cycles are already settled in git
  history and on-chain. Reverts are detected and warned about in the run log so
  the decision stays visible; corrections belong to a later cycle, not to the
  math of a computed one (see
  [how-it-works.md](docs/how-it-works.md#revert-prs)).

The formula, applied in BigInt, never JS number:

```
contributor_amount = floor(cycle_pool_amount * contributor_issues_closed / total_issues_closed_this_cycle)
```

The integer-division remainder is recorded as `dustRemainder` in the manifest
and left in the vault — never silently dropped, never auto-redistributed.

## How it works

```
splitstream.yml (registry) ──┐
cycle_pool_amount (input) ───┤
since / last committed manifest ─┼─► ingest (Octokit) ─► counts ─► manifest ─► merkle ─► relay (Soroban RPC)
GITHUB_TOKEN / ORACLE_SECRET ┘                                                     └─► manifests/cycle-<id>.json
```

0. **Malware scan** — unless `malware_scan: false`, static-scans the checkout
   for leaked keys, download-and-run shell lines, reverse shells, cryptominers,
   obfuscated `eval`, remote code loading, Unicode bidi-control characters,
   `.npmrc` registry overrides pointing at unknown hosts, and long
   high-entropy strings that look like credentials.
   High/critical findings fail the run; low/medium ones are warnings.
   Symbolic links are not silently skipped: each one is reported with its
   repository-relative path, its target, and whether the target stays inside
   or points outside the repository. Links are never followed or scanned, so a
   link to a file outside the checkout cannot pull that file into the scan.
   CI also supports an incremental mode that scans only the files changed in a
   pull request (see [Incremental pull-request scanning](#incremental-pull-request-scanning)).
1. **Registry** — loads and zod-validates `.github/splitstream.yml`. Any
   malformed strkey, duplicate handle, empty repo list, or missing
   `vaultContract` fails the run loudly (`core.setFailed`, non-zero exit).
   Nothing is ever silently skipped.
2. **Cycle window** — the window for cycle *N* starts at the `generatedAt` of
   the last committed manifest, `manifests/cycle-(N-1).json`, this repo's own
   audit trail. The deployed contract has no "latest cycle" call and is never
   queried for the boundary; `get_cycle_info(cycle_id)` is called only as a
   sanity check that the committed manifest's cycle actually landed on-chain.
   For cycle 0 (no committed manifest) and dry runs, the `since` input supplies
   the boundary. One shared window for the whole org. A `since` earlier than
   the last committed manifest's `generatedAt` is rejected — that window would
   overlap the previous cycle and could double-count merged PRs. Dry-run
   artifacts (`cycle-<id>.dry-run.json`) never advance the window.
3. **Ingest** — for every repo in the registry, crawls merged PRs inside the
   window and matches GitHub closing keywords in PR bodies. Issue numbers are
   always resolved as owner/repo/issueNumber — numbers are only unique per repo.
   A PR whose `updated_at` is later than `merged_at` has that timestamp recorded
   as `bodyEditedAt` and produces a warning, because a post-merge body edit could
   have added closing keywords and changed payout math.
4. **Payouts** — the
   [count-based payout rule](#the-count-based-payout-rule) is applied per
   contributor. The leaf format is unchanged by that formula: the contract only
   ever verifies `(address, amount)` pairs, so the formula never enters the leaf.
   Two payout entries resolving to the same Stellar address fail the run before
   any tree is built — two leaves for one wallet would make that payee's claim
   ambiguous.
5. **Manifest + Merkle** — the distribution manifest is written atomically
   (temp file in the same directory, then rename) to
   `manifests/cycle-<id>.json` **before** any relay, so the on-chain root is
   always independently reproducible from a file in git history. An existing
   `cycle-<id>.json` is never rewritten with different content: a byte-identical
   rerun is a no-op, anything else fails the run. The Merkle leaves are
   `sha256(Address XDR || i128 XDR)` — byte-identical to splitstream-core's
   `merkle::leaf_hash` (see [Merkle leaf format](#merkle-leaf-format)).
6. **Relay** — unless `dry_run`, builds and signs
   `post_cycle_root(cycle_id, root, total_amount)` with the oracle keypair,
   submits via Soroban RPC, **polls until the transaction lands**, and fails the
   run if it doesn't. Before any RPC call, the configured secret is asserted to
   resolve to the registry's `oracleAccount` — a mismatch fails loudly instead of
      relaying from the wrong identity — and the relay target's contract id is
   asserted to equal the registry's `vaultContract` before anything is signed,
   so a typo or stale vault id cannot reach the wrong contract. Before signing,
   the ScVal bytes in the transaction envelope are pinned byte-for-byte against
   the Merkle root buffer, and the total fee must fit under the `max_fee` input
   (default 10,000,000 stroops = 1 XLM) so a fee spike cannot drain the oracle
   account. The tx hash + ledger are written to the job
   summary. An optional `FEE_BUMP_SECRET_KEY` wraps the tx in a fee bump when
   the relay account's own balance is a concern — the bump's outer fee is
   capped by `max_fee` too. Once the transaction lands, the
   action reads `get_cycle_info(cycleId)` back and fails unless the stored root
   and `total_amount` are exactly what it submitted — a `SUCCESS` status alone
   does not prove the right vault stored the right root.

## The Soroban contract in this repo

[`contracts/vault/`](contracts/vault/) is a SEP-41 vault compiled to
`wasm32v1-none`. It is the on-chain half of this pipeline: one Merkle root per
cycle, and payouts only to contributors who can prove their
`(address, amount)` leaf against it.

| Function | Auth | What it does |
|---|---|---|
| `initialize(admin, oracle, token)` | admin | One-time wiring of the dispute authority, the CI relay key and a SEP-41 token contract; initialization rejects addresses that do not expose the token interface. |
| `deposit(from, amount)` | `from` | Pulls pooled funds into the vault. |
| `post_cycle_root(cycle_id, root, total_amount)` | oracle | The exact call `src/relay.ts` submits. Rejects re-posts and non-increasing cycle ids. |
| `challenge_and_replace_root(cycle_id, new_root, new_total)` | admin | One correction during the 24h dispute window, before any claim. |
| `credit_claim(contributor, cycle_id, amount, proof)` | `contributor` | Verifies the sorted-pair Merkle proof and credits a pull-payment balance. Opens claims after 24h. |
| `withdraw(contributor)` | `contributor` | Pays the credited balance (effects before interaction). |
| `get_cycle_info`, `get_latest_cycle`, `get_balance`, `has_claimed`, `get_total_credited` | — | Read-only views. |

The Rust tests pin the **same golden values** the TypeScript suite reads from
`test/fixtures/merkle.golden.json` (the leaf hash and the 3- and 4-leaf roots),
so a drift in either leaf hashing implementation fails CI: the contract cannot
silently reject every claim.

```bash
cargo test --workspace          # contract + cross-language Merkle golden tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
stellar contract build --package splitstream-vault
# -> target/wasm32v1-none/release/splitstream_vault.wasm
```

`stellar contract build` (stellar-cli v30, matching soroban-sdk 29) is required
for the deployable artifact; a plain `cargo build --target wasm32v1-none` does
not run the SDK's spec-shaking step.

Deploy and initialize against testnet (any funded identity works):

```bash
stellar contract deploy \
  --wasm target/wasm32v1-none/release/splitstream_vault.wasm \
  --source-account <funded-identity> --network testnet \
  --alias splitstream-vault

stellar contract invoke --id <C...> --source-account <funded-identity> \
  --network testnet -- initialize \
  --admin <G...> --oracle <G...> --token <C...>
```

Then point `vaultContract` in `.github/splitstream.yml` at the deployed id.

### Testnet deployment (bundled contract)

A demo instance of this contract is live on testnet, so the code and its on-chain
state can be inspected without building anything:

| | |
|---|---|
| Contract | `CBW35L2YQUIPK32XZKT2DJLXU3YNI7KRAFV5WWPR7VF6GUUEINI3ABDN` |
| Explorer | https://stellar.expert/explorer/testnet/contract/CBW35L2YQUIPK32XZKT2DJLXU3YNI7KRAFV5WWPR7VF6GUUEINI3ABDN |
| WASM hash | `776755d65a12e971bda1c7f069dc1ef8a12a3aaa1d4ec316544741bbc1ebc06f` |
| Deploy tx | https://stellar.expert/explorer/testnet/tx/031570ceaaa480a00cacdad15498686222fc4261b05ff70d3bc81702cd26fae7 |
| Initialize tx | https://stellar.expert/explorer/testnet/tx/638a545ef7b3529b83d9e937f3706b3e155da7332d8118f009f729d5938208f8 |
| Admin / oracle | `GARBYM726NP5J77WOXQXX6KDXJUPOVWJDVEVDLAR7XYSTFQPSJHP22IL` (throwaway) |
| Token | `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC` (native SAC) |

This is a demo, not a treasury: its admin/oracle is a throwaway key that is not
in this repo, it holds no funds, and no cycle has been posted
(`get_latest_cycle` returns void). Deploy your own instance and initialize it
with your own admin/oracle/token before pointing `vaultContract` at it.

## Configuration — `.github/splitstream.yml`

The registry must be present in the repo that runs the action — normally the
org's treasury repo, whichever repo runs the scheduled workflow (see
[Quick start](#quick-start)). It is validated against the strict zod schema in
[`schemas/splitstream.schema.ts`](schemas/splitstream.schema.ts):

```yaml
version: 1
repos:                                  # every repo whose merged PRs count toward this treasury's cycle
  - owner: your-org
    name: splitstream-core
  - owner: your-org
    name: splitstream-actions
  - owner: your-org
    name: splitstream-sdk-cli
contributors:
  - github: octocat
    stellar: GABCD1234...               # G... public key, 56 chars, checksum-verified
  - github: some-dev
    stellar: GXYZ9876...
oracleAccount: GORACLE...               # the relay's own public key, for self-verification
tokenContract: CABCDEF...               # deployed SEP-41 token contract id
vaultContract: CVAULT123...             # one deployed splitstream-core contract for the whole org treasury
network: testnet                        # "testnet" | "mainnet"
```

Validation is deliberately strict: G/C strkeys are checksum-verified (length +
version byte + CRC16-XModem), duplicate GitHub handles (case-insensitive) and
duplicate repos are rejected, `repos`/`contributors` must be non-empty,
`vaultContract` is required, `network` must be `testnet`|`mainnet`, and unknown
top-level keys are rejected so typos like `vaultContractt` cannot pass silently.

`vaultContract` and `tokenContract` must match the ids under
[Deployed — Testnet](#deployed--testnet), and `oracleAccount` must be the
account that `ORACLE_SECRET_KEY` signs for.

## Workflow

[`.github/workflows/cycle-close.yml`](.github/workflows/cycle-close.yml)
runs the action weekly (`schedule`) or via `workflow_dispatch`. For schedule runs,
per-cycle configuration comes from repo variables:

- `CYCLE_POOL_AMOUNT` — required; the pool for that week's cycle, in stroops.
- `CYCLE_ID` — only needed for cycle 0; subsequent ids come from the committed
  `manifests/` audit trail (last committed cycle + 1).

The workflow commits the generated manifest (`manifests/cycle-<id>.json`) as the
audit trail and pushes it — the on-chain root must always be reproducible from
git history. Cycle 0 has no previous manifest, so it must be seeded manually and
can be backfilled from the run artifact; see
[Backfilling the cycle 0 manifest](docs/cycle-0-manifest-backfill.md). Manual
runs can pass `dry_run: true` to self-test without touching the chain. Each run also uploads its generated manifest as an artifact for 90
days. A dry run dispatched from an open PR's exact head commit posts or updates a
comment with the computed cycle id, Merkle root, and dust remainder. The
`malware_scan` dispatch input can be disabled only for a reviewed false positive.
Prefer an [inline suppression](#suppressing-a-reviewed-scanner-finding) for a
single reviewed line; it keeps the rest of the scan in force.

### Suppressing a reviewed scanner finding

A reviewed line can waive exactly one scanner rule with a comment that says why
it is safe, either on the line itself or on the line directly above it:

```js
const render = compile(tpl); // splitstream-scan-ignore new-function -- template is a build-time literal
```

```sh
# splitstream-scan-ignore-next-line download-and-run -- pinned installer, checksum verified below
./fetch-and-install.sh
```

Any comment style works (`//`, `#`, `/* ... */`, `<!-- ... -->`). The rule id
is the one shown in the finding (for example `new-function` or
`high-entropy-string`), one per comment; other rules on the same line still
fire. `.npmrc` registry findings and the scan-limit/timeout notices cannot be
suppressed. The reason after `--` is required and
must be at least 10 characters. A suppressed finding is still reported as a
non-blocking `suppressed` finding (severity low) carrying the waived rule and
the reason, so reviewers see every waiver on the run page. A marker with no rule
id, an unknown rule id, or a missing or too-short reason suppresses nothing and
is itself reported as `invalid-suppression` (severity medium).

### Incremental pull-request scanning

Scanning the whole tree on every pull request is wasteful. The CI `Malware
scan` job runs the scanner in incremental mode for `pull_request` events and
scans only the files changed by the PR; pushes to `main` keep the full-tree
scan. Run it locally with:

```bash
npm run scan:build
npm run scan -- --incremental --base origin/main --head HEAD
```

Incremental mode diffs the merge base of `--base` and `--head` (default
`HEAD`), which is the correct comparison for a pull request: changes that
landed on the base branch after the branch point do not count. Behaviour:

- **Added, modified, copied, and renamed** files are scanned at their current
  path; a rename is scanned under its new path, never the old one.
- **Deleted** files are never read, so they cannot produce findings or
  symlink reports.
- **Symbolic links** in the diff are reported exactly as in full-tree mode
  (including links whose target is outside the repository) and are never
  followed.
- Changed paths are normalized and must stay inside the repository; a diff
  path that is absolute, drive-qualified, or climbs out with `..` is skipped
  and logged.
- Every skipped path is logged with the reason (deleted, ignored, binary,
  oversized, missing at head, or outside the repository).

The diff requires the base commit and a merge base to exist locally. If either
is missing — a shallow clone, an unfetched base branch, unrelated history, or
a git error — the scanner logs the reason and **falls back to a full-tree
scan** rather than silently skipping files. An empty diff is a valid
incremental result: nothing changed, nothing is scanned. `--incremental`
requires `--base`; `--base`/`--head` without `--incremental` is an error. The
mode reads only Git diff metadata — never issue labels, points, or scoring.

### Symlink reporting

A symbolic link is never followed during traversal. Instead the scanner
reports it with its repository-relative path, the target exactly as stored
(relative or absolute), the resolved repository-relative path when it stays
inside, and a scope:

| Scope | Meaning | Severity |
| --- | --- | --- |
| `internal` | Target resolves inside the repository | low |
| `external` | Target resolves outside the repository; not followed or scanned | medium |
| `unresolved` | Cyclic or too deeply chained to resolve | low |

Broken links are reported as `internal` with `broken: true` and
`resolvedPath: null`. Chained links are resolved hop by hop while every hop
stays inside the repository; a chain that leaves the repository is `external`.
Classification also checks the real path of each target's parent, so a
directory symlink cannot smuggle resolution outside the checkout. Symlink
reports appear in annotations, the job summary (`## Symbolic links`), the
JSON report (`symlinks` array, present only when links exist), and SARIF
(`symlink` rule) in both full-tree and incremental modes.

## Action inputs & outputs

See [`action.yml`](action.yml) for the full reference. Key inputs:

| Input | Required | Meaning |
|---|---|---|
| `cycle_pool_amount` | yes | Pool to distribute, in stroops (string). Set per cycle — never inferred. |
| `cycle_id` | cycle 0 / dry runs | Cycle id for the manifest and relay; otherwise inferred from the committed `manifests/` audit trail (last cycle + 1). |
| `since` | cycle 0 / dry runs | Cycle start boundary (ISO 8601); otherwise taken from the last committed manifest's `generatedAt`. |
| `dry_run` | no | Compute manifest + Merkle root only; skip queries and relay. |
| `simulate_relay` | no | Relay dry-run: run against the chain, then simulate `post_cycle_root` and report success and the resource fee — never signed or submitted. Not combinable with `dry_run`. |
| `config_path` | no | Path to the registry (default `.github/splitstream.yml`). |
| `rpc_url` | no | Soroban RPC override; defaults from `network`. |
| `manifest_dir` | no | Manifest output dir (default `manifests`). |
| `malware_scan` | no | Scan the checkout for malware indicators before building the manifest and fail on high/critical findings (default `true`). Symbolic links are reported (never followed) in the log and job summary. |
| `malware_scan_severity_threshold` | no | Lowest severity that fails the scan: `low`, `medium`, `high` (default), or `critical`. Set `medium` to make medium findings block the run instead of only warning. Invalid values fail the run. |
| `max_fee` | no | Maximum total fee (stroops) the relay may pay for `post_cycle_root`, including a fee-bump outer fee; the run fails before signing above the cap (default `10000000` = 1 XLM). |
| `exclude_authors` | no | Optional comma-separated list of GitHub handles whose merged PRs are excluded from issue counts and the payout denominator (e.g. maintainer cleanup PRs). |

Outputs: `cycle_id`, `manifest_path`, `merkle_root`, `dust_remainder`, `dry_run`
(`true` whenever nothing was posted on-chain), `relay_simulated`,
`simulated_resource_fee` (only with `simulate_relay`), and
`unregistered_contributors`.

### Secrets / environment

- `GITHUB_TOKEN` — Octokit auth (workflow supplies `secrets.GITHUB_TOKEN`).
- `ORACLE_SECRET_KEY` — the relay/oracle keypair (S... secret). **Required unless
  `dry_run=true`. Never logged, never written to a file, never echoed in a debug
  step.** This is the account that signs `post_cycle_root`; it must exist, be
  funded on the target network, and resolve to the registry's `oracleAccount`
  (enforced before every relay).
- `FEE_BUMP_SECRET_KEY` — optional; a second funded keypair used as the fee-bump
  source when the oracle's own XLM balance is a concern.

## Manifest format

The action is the **producer** of this format; [splitstream-sdk-cli] consumes it.

```json
{
  "version": 1,
  "cycleId": 4,
  "generatedAt": "2026-09-10T00:00:00Z",
  "poolAmount": "5000000000",
  "totalIssuesClosed": 4,
  "entries": [
    {
      "github": "octocat",
      "stellar": "GABCD...",
      "issuesClosed": 3,
      "amount": "3750000000",
      "proof": ["<hex-encoded-32-byte-sibling>"]
    }
  ],
  "dustRemainder": "3",
  "merkleRoot": "hex-encoded-32-byte-root"
}
```

The machine-readable JSON Schema for this format is
[`schemas/distribution-manifest.schema.json`](schemas/distribution-manifest.schema.json).

All amounts are decimal strings (stroops). `totalIssuesClosed` is the sum of
`entries[].issuesClosed` — the payout denominator. `dustRemainder` is always
present — even when it is `"0"`. `version` is the manifest format version
(currently `1`); new manifests always include it, and consumers must reject
missing or unsupported versions. Manifests written before this field existed
are still read as legacy v1 by cycle-window discovery. See the
[manifest reference](docs/manifest-reference.md#format-version).

Run `npm run verify:manifest` to validate committed
`manifests/cycle-<id>.json` files and re-derive their Merkle roots. A successful
check prints `OK` and exits `0`; a missing, malformed, unversioned/unsupported,
or mismatched manifest prints `FAIL` and exits non-zero. Pass a cycle id (for
example `npm run verify:manifest -- 4`) or a manifest path to check one file.

## Merkle leaf format

```
leaf = sha256( xdr_encode(ScVal(Address(stellar_pubkey))) || xdr_encode(ScVal(i128(amount))) )

Address XDR (44 bytes):  u32(SCV_ADDRESS=18) | u32(SC_ADDRESS_TYPE_ACCOUNT=0) | u32(publickey ED25519=0) | ed25519(32)
i128 XDR     (20 bytes):  u32(SCV_I128=10) | int64 hi | uint64 lo
```

This is the full ScVal-form XDR produced by soroban-sdk's `ToXdr` trait (verified
against the Rust SDK source — `ToXdr` serializes "to XDR in its ScVal form"). We
deliberately do **not** use any Merkle library's default leaf hashing. **The leaf
format is independent of the payout formula** — it hashes only `(address,
amount)` pairs, so the count-based formula needed no contract change.

Tree construction: **sorted-pair Merkle tree** — at each level, children are
paired left-to-right and concatenated in ascending byte order before hashing; an
odd node is promoted unchanged. Leaves are ordered by **ascending stellar pubkey
bytes** (deterministic, independent of handle casing), so the root is
reproducible from the manifest alone. [`contracts/vault/src/merkle.rs`](contracts/vault/src/merkle.rs)
implements exactly this and is pinned to the same fixture; a relocation or
re-implementation of the contract must keep both. `src/merkle.ts` also exports
`getMerkleProof()` and `verifyMerkleProof()`, which checks a proof against a root
and rejects tampered siblings.

Proofs are generated from the same tree: `buildMerkleProof(entries, stellar,
amount?)` returns the proven leaf, its index, the sibling path bottom-up, and a
direction per sibling (`'left'` means the pair folds as
`sha256(sibling || hash)`). `merkleProofForIndex(tree, index)` does the same for
an already-built tree, and `verifyMerkleProofPath(proof)` folds the path back to
the root using the recorded directions. The sibling list is exactly the
`proof: Vec<BytesN<32>>` that
`credit_claim(contributor, cycle_id, amount, proof)` takes; directions are extra
metadata for consumers that verify without sorting. A promoted odd node has no
sibling at its level, so that level contributes no entry. For the
contract-facing sorted-pair check, `getMerkleProof(tree, stellar, amount)`
returns just the sibling list and `verifyMerkleProof(stellar, amount, proof,
root)` folds it without needing directions.

The cross-language golden test (`test/merkle.test.ts` +
`test/fixtures/merkle.golden.json`) pins the leaf hash and tree roots; see
[CONTRIBUTING.md](CONTRIBUTING.md#regenerating-the-fixture) for how to regenerate
the fixture on both the TypeScript and Rust sides in one commit, and for the
verified 2026-09-10 cross-check against splitstream-core's Rust test suite.

## Contract interface (relay target)

The one integration point with the deployed contract, isolated in
[`src/relay.ts`](src/relay.ts). Both
[`contracts/vault/`](contracts/vault/) here and splitstream-core implement it:

- `get_cycle_info(cycle_id: u64) -> Option<CycleInfo>` — one cycle's info,
  keyed by the id the caller supplies (the contract cannot enumerate cycles);
  `None` (ScVal void) when that cycle has no record. `CycleInfo` is a
  `#[contracttype]` record serialized as an ScVal map keyed by field-name
  symbols: `{ root: Bytes(32), total_amount: i128, posted_at: u64,
  claims_started: bool, replaced: bool }`.
- `post_cycle_root(cycle_id: u64, root: Bytes(32), total_amount: i128)`

If the deployed contract's field types/order differ, adjust `parseCycleInfo`
there — it is the only place that decodes the reply, and it throws rather than
guess on any unexpected shape.

## Deployed — Testnet

| | |
|---|---|
| Vault contract (relay target) | `CCC2LP2LOYZOLA2JW4C4K7JMR3TRJZIKHDSQYSFJ3R3MCDJLVBT3PZOC` |
| Explorer | https://stellar.expert/explorer/testnet/contract/CCC2LP2LOYZOLA2JW4C4K7JMR3TRJZIKHDSQYSFJ3R3MCDJLVBT3PZOC |
| Network | Test SDF Network ; September 2015 (Testnet) |

## Development

```bash
npm install
npm run check      # typecheck + unit tests + ncc build
npm test           # unit tests only
npm run test:integration  # gated testnet suite (skips unless gates are set)
npm run typecheck
npm run verify:manifest  # verify manifests/cycle-<id>.json roots
npm run build      # ncc bundle -> dist/ (action runtime uses dist/index.js)

# Soroban contract (Rust)
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
stellar contract build --package splitstream-vault
```

Testnet integration tests are gated behind env flags — see
[CONTRIBUTING.md](CONTRIBUTING.md#testing).

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) for the
build/test workflow and PR expectations, and [SECURITY.md](SECURITY.md) for
the security model and responsible-disclosure process. Found a bug or have a
feature idea? [Open an issue](https://github.com/Oyinkans0la12/splitstream-actions/issues).

## Contributors

[![Contributors](https://contrib.rocks/image?repo=Oyinkans0la12/splitstream-actions)](https://github.com/Oyinkans0la12/splitstream-actions/graphs/contributors)

## Community

- 💬 **GitHub Issues** — bug reports, feature requests, and design discussion
- 🔒 **Security** — report vulnerabilities privately per [SECURITY.md](SECURITY.md)

## Socials

- 💬 **Discord** — [join the server](https://discord.gg/DzSUheDtQ)
- ✈️ **Telegram** — [join the group](https://t.me/+zOMeL6fD6uY1ODhk)

## Maintainers

<table>
  <tr>
    <td align="center">
      <a href="https://github.com/Oyinkans0la12">
        <img src="https://github.com/Oyinkans0la12.png" width="100" alt="Oyinkans0la12" />
      </a>
      <br />
      <strong>Oyinkans0la12</strong>
      <br />
      Smart Contract Engineer
      <br />
      <a href="https://github.com/Oyinkans0la12">GitHub</a>
    </td>
    <td align="left">
      <strong>Contact</strong>
      <br />
      <a href="https://github.com/Oyinkans0la12/splitstream-actions/issues">GitHub Issues</a> — primary channel for bugs, feature requests, and design discussion
      <br />
      🔒 For vulnerabilities, use a <a href="https://github.com/Oyinkans0la12/splitstream-actions/security/advisories/new">private security advisory</a> per SECURITY.md
    </td>
  </tr>
</table>

## License

This project is licensed under the MIT License — see [LICENSE](./LICENSE) for details.

[splitstream-core]: https://github.com/Oyinkans0la12/splitstream-core
[splitstream-sdk-cli]: https://github.com/Oyinkans0la12/splitstream-sdk-cli
