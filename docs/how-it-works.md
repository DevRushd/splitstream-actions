# How it works

One workflow run closes one cycle. Everything below happens inside
`src/index.ts`'s `main()`, in this order.

0. **Malware scan**. Unless `malware_scan=false`, `scanDirectory()`
   (`src/scanner.ts`) walks the checked-out repo and flags leaked keys,
   download-and-run shell lines, reverse shells, cryptominers, obfuscated
   `eval`, remote code loading, Unicode bidi-control characters, committed
   `.npmrc` files whose `registry=` / `@scope:registry=` points at a host other
   than `registry.npmjs.org`, `registry.yarnpkg.com`, or `npm.pkg.github.com`
   (high), and long high-entropy strings (medium; base64-like tokens of 32+
   chars with ≥ 4.5 bits/char, or 32+ char hex next to a credential keyword;
   lockfiles are skipped). Findings at or above
   `malware_scan_severity_threshold` (default `high`, so high and critical)
   are errors and fail the run before anything is computed; findings below it
   are warnings. Set the threshold to `medium` to make medium findings block
   too. A markdown table of findings is
   written to the job summary so reviewers see them on the run page. Matching
   is bounded — lines are truncated to 10,000 chars and each file has a 1s
   scan budget; hitting either bound is reported as a low-severity finding
   rather than silently skipped. `.git/`, `node_modules/`, `dist/`,
   `target/`, and test fixtures are skipped. A reviewed line can waive one
   rule with a `splitstream-scan-ignore` comment (same line) or a
   `splitstream-scan-ignore-next-line` comment (line above), each naming the
   rule id followed by `-- <reason>`; the
   reason is mandatory, the waived finding stays visible as a low `suppressed`
   finding, and a malformed marker is reported as `invalid-suppression`.
   Symbolic links are never followed; each one is reported with its
   repository-relative path, raw target, and scope — `internal` (target inside),
   `external` (target outside, medium severity, never read), or `unresolved`
   (cyclic or too deep) — plus a `broken` flag. Reports appear as annotations,
   in the job summary, in the JSON report (`symlinks`), and in SARIF.
   The pull-request CI job runs the same scanner in incremental mode
   (`--incremental --base <PR base SHA> --head <PR head SHA>`), scanning only
   the added, modified, renamed, and copied files in the diff; deleted files
   are skipped and symlinks are reported at their current path. If the base
   commit or merge base is unavailable (shallow clone, unfetched branch), the
   scan falls back to the full tree and logs why. See the
   [developer guide](developer-guide.md#running-the-malware-scanner-locally).
1. **Registry load**. `loadRegistry()` (`src/registry.ts`) reads the file at
   `config_path` (default `.github/splitstream.yml`) and validates it against
   the strict zod schema in `schemas/splitstream.schema.ts`. Invalid YAML, a
   `G...`/`C...` strkey that fails its checksum, a duplicate repo or handle, an
   empty `repos`/`contributors` list, or an unknown top-level key aborts the run
   via `core.setFailed`. Nothing is skipped or repaired.
2. **Cycle window**. For a real run the boundary comes from this repo's own
   committed audit trail: `readLastManifestWindow()` (`src/manifest.ts`) finds
   the highest `manifests/cycle-<id>.json`, and the new cycle is that id + 1
   starting at that manifest's `generatedAt`. Git history, not chain state, is
   the source of truth for the window — the full splitstream-core vault has no
   "latest cycle" call; `get_cycle_info(lastCycleId)` is called only as a sanity
   check, and a disagreement only produces a warning. The reference vault in
   [`contracts/vault/`](../contracts/vault/) does expose `get_latest_cycle`, so
   the head of the cycle trail can also be read from chain state. When no
   manifest exists yet (cycle 0), the `since` and `cycle_id` inputs supply the
   boundary instead, and both are required. An explicit `since` earlier than
   the last committed `generatedAt` (including in dry runs) is rejected as an
   overlapping window that could double-count merged PRs; dry-run artifacts
   never advance the window.
3. **Ingest**. `ingestCycle()` (`src/ingest.ts`) lists closed PRs in every repo
   in `repos` (`octokit.paginate(octokit.rest.pulls.list, { state: 'closed',
   per_page: 100 })`), keeps those whose `merged_at` is at or after the window
   start, and matches GitHub closing keywords in each PR body. A PR closed
   without merging, one with an unparseable `merged_at`, or one with no author
   is skipped with a warning. A PR whose `updated_at` postdates `merged_at` is
   recorded with a `bodyEditedAt` timestamp and warned about: GitHub's REST API
   does not expose a separate body-edit timestamp, so a post-merge update is
   surfaced for review as a possible changed closing reference.
4. **Count**. `countIssuesByContributor()` (`src/counts.ts`) reduces the
   (PR, issue) pairs to distinct issues per PR author. Distinctness is per
   `owner/repo#issueNumber`, because issue numbers are only unique within a
   repo. GitHub handles are matched case-insensitively (registry canonical
   casing for registered contributors, first-seen casing for unregistered), and
   an issue is counted once per cycle even if it is closed, reopened, and
   closed again by merged PRs in the window — PRs are ordered by merge time, so
   the first merged PR wins and later closes of the same
   `owner/repo#issueNumber` add nothing for anyone. Issues still open at cycle
   end never enter the counts. Counts are summed across every repo. PR authors
   missing from the registry are warned about, paid nothing, and listed in the
   `unregistered_contributors` output (a sorted, deduplicated, case-insensitive
   JSON array of `{ github, issues, repos[] }` with sorted repos) and the job
   summary. If the same issue is referenced as closed by PRs from different
   authors, the run warns with the issue key and the claiming authors/PRs —
   such competing claims can inflate `totalIssuesClosed` and need review before
   payout.
5. **Compute shares**. `computePayouts()` (`src/manifest.ts`) applies the payout
   rule below. A pool that is not a positive integer, or a cycle in which no
   issue was closed, throws instead of producing a distribution.
6. **Build the Merkle tree**. `buildMerkleRoot()` (`src/merkle.ts`) hashes the
   `(stellar, amount)` pairs — format in
   [Manifest reference](./manifest-reference.md#merkle-leaf-format).
7. **Write the manifest**. `manifests/cycle-<id>.json` (`cycle-<id>.dry-run.json`
   in a dry run) is written atomically — temp file in the same directory, then
   rename, so a crash cannot leave a truncated manifest — **before** any relay,
   so the on-chain root is always reproducible from a file in git history. New
   manifests include `"version": 1`, and the published JSON Schema is
   [`schemas/distribution-manifest.schema.json`](../schemas/distribution-manifest.schema.json);
   run `npm run verify:manifest` to validate the format version and re-derive
   the stored Merkle root.
8. **Relay**. Unless `dry_run`, `relayCycleRoot()` (`src/relay.ts`) builds and
   signs `post_cycle_root(cycle_id, root, total_amount)`, submits it via Soroban
   RPC, polls until the transaction lands, and fails the run if it does not.
   Two guards run before anything is signed: the ScVal bytes in the built
   envelope are re-parsed and pinned byte-for-byte against the Merkle root
   buffer (`assertRootArgPinned`), and the transaction's total fee must fit
   under the `max_fee` input (default 10,000,000 stroops = 1 XLM) so a fee
   spike cannot drain the oracle — or fee-bump — account. `total_amount` is
   the sum of the manifest's entry amounts — the pool minus the dust
   remainder, not the pool. After confirmation it reads
   `get_cycle_info(cycle_id)` back and fails unless the stored `root` and
   `total_amount` are byte-for-byte what was submitted, so a relay is never
   reported as complete just because the transaction executed. With
   `simulate_relay`, `simulateCycleRoot()` builds the same transaction and only
   simulates it, reporting success and the resource fee; nothing is submitted.
9. **Claim (later, by contributors)**. 24 hours after the root is posted, a
   contributor proves their `(address, amount)` leaf against the on-chain root
   with `credit_claim`, which credits a pull-payment balance they then
   `withdraw`. The contract in [`contracts/vault/`](../contracts/vault/) is the
   reference implementation of this step; the leaf format it verifies is the one
   step 6 produced.

## The payout rule

The single most important fact about this repo, and the rule
[splitstream-sdk-cli] re-simulates when it checks a cycle.

**An issue counts when it was closed via a merged PR that contains a recognized
GitHub closing keyword in one of the tracked repos, inside the cycle window.
That is the whole rule.**

- **No label of any kind is read.** Complexity, type, size and `points:*` labels
  are informational only and play no part in payout math.
- Recognized keywords are `close`/`closes`/`closed`, `fix`/`fixes`/`fixed`, and
  `resolve`/`resolves`/`resolved`, each followed by `#<issue-number>`, matched
  case-insensitively (`CLOSING_KEYWORD_RE` in `src/ingest.ts`). References are
  only matched inside the PR's own repo — `owner/repo#123` is not a closing
  reference, matching GitHub's own behaviour.
- Every qualifying issue counts equally: one issue, one share of the pool
  denominator. Nothing weights an issue by difficulty.
- Each distinct issue closed by a contributor's PRs increments their count
  exactly once; two PRs from the same author referencing the same issue are one
  issue. Counts are summed across every repo in the registry before shares are
  computed.
- Credit goes to the **PR author**, not the issue author. PR authors who are
  missing from the registry are never paid, and are reported loudly so they can
  be added before the next cycle.

The formula, applied in `BigInt`, never in JS `number`:

```
contributor_amount = floor(cycle_pool_amount * contributor_issues_closed / total_issues_closed)
```

Worked example — a pool of 5,000,000,000 stroops (500 XLM) with three
contributors closing 3, 2 and 2 issues (7 distinct issues total):

| Contributor | Issues closed | Amount (stroops) |
|---|---|---|
| alice | 3 | `floor(5000000000 * 3 / 7)` = 2,142,857,142 |
| bob | 2 | `floor(5000000000 * 2 / 7)` = 1,428,571,428 |
| carol | 2 | `floor(5000000000 * 2 / 7)` = 1,428,571,428 |
| **total** | **7** | **4,999,999,998** |

The undistributed 2 stroops are the **dust remainder**: recorded as
`dustRemainder` in the manifest and left in the vault. It is never silently
dropped and never auto-redistributed. Contributors with no qualifying issues do
not appear in the manifest at all.

## Revert PRs

**Policy (decided): a revert PR never un-counts the issues its original PR
closed.**

When a merged PR's work is reverted later — GitHub's Revert button, or a manual
`git revert` — the issues that original PR closed stay counted for the cycle
that saw them close. The reasons, in order of weight:

- The qualifying rule above is **frozen and event-based**: an issue counted
  when it was closed by a merged PR with a closing keyword inside the window.
  A revert does not reopen the issue (GitHub never reopens issues on a revert),
  so the qualifying event is not undone.
- Mapping a revert back to its original PR reliably needs extra commit→PR API
  calls whose failure modes must never silently change a payout.
- Cycles are settled in git history and on-chain: a committed manifest (and
  possibly a posted root) cannot be retroactively edited without breaking the
  audit trail the whole system rests on.

Reverts are therefore **reported, not netted**: `isRevertPullRequest()`
(`src/ingest.ts`) flags merged PRs shaped like `Revert "<original title>"` or
carrying `This reverts commit …`, `ingestCycle()` returns them as
`revertedPrs`, and the run log warns for each one. A revert PR that itself
contains closing keywords counts for its own author like any other PR — the
counting math has no revert special-case; only the reporting does. If reverted
work must stop being paid, that is a human decision in a later cycle (reopen
and re-close the issue through a fresh PR), never an adjustment to a cycle
already computed.

## Cross-repo aggregation

One cycle covers every repo listed in the registry's `repos` list, not just the
repo the workflow runs in. The window is one shared boundary for the whole org:
a contributor who closed issues in splitstream-core and splitstream-sdk-cli this
cycle gets **one** combined amount and **one** Merkle leaf, not two claims. This
is what makes org-level settlement work — an open-source team's approved work is
usually spread across several repos under the same owner.

Set `repos` to exactly the repos whose merged PRs should pay out of this
treasury. A repo left out of the list contributes nothing, and no warning is
emitted for it.

## Oracle and vault preflight

Before any RPC call, `relayCycleRoot()` asserts that the configured
`ORACLE_SECRET_KEY` resolves to the exact `oracleAccount` declared in the
registry, and throws when it does not:

> oracle identity mismatch: ORACLE_SECRET_KEY resolves to G..., but the
> registry's oracleAccount is G...; refusing to relay

It also asserts that the `Contract` being relayed has the exact contract id
declared as `vaultContract` in the registry, before any signature is produced:

> vault contract id mismatch: relay target is C..., but the registry's
> vaultContract is C...; refusing to sign or relay

This matters in both directions. A stale registry means the cycle was computed
under a contributor set that no longer matches the deployed config, and relaying
from the wrong identity means signing a root the contract's oracle gate would
reject — or, worse, signing with a key that was never intended to hold that
authority. A typo'd vault contract id would otherwise only surface after a
confirmed transaction hit the wrong contract. There is no override flag: both
checks run in `relayCycleRoot` itself, so every relay path goes through them.
See [SECURITY.md](../SECURITY.md) for the secret-handling rules around this
keypair.

## The window boundary is compared as epochs, not strings

The `since` value is operator-supplied and only validated through `Date.parse`,
which also accepts shapes GitHub never emits (a `+02:00` offset, a date-only
value) that do not sort lexicographically next to GitHub's canonical
`YYYY-MM-DDTHH:MM:SSZ` `merged_at`. The window is therefore half-open —
`[since, now)`: a PR merged exactly at `since` is included, and one merged 1ms
before `since` is excluded. Every comparison is on parsed epochs. Comparing
the raw strings would silently drop in-window PRs, which understates
`totalIssuesClosed` and so overpays every contributor in the cycle.

[splitstream-sdk-cli]: https://splitstream.gitbook.io/splitstream-sdk-cli/
