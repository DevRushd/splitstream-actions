import * as core from '@actions/core';
import { getOctokit } from '@actions/github';
import process from 'node:process';
import { Keypair } from '@stellar/stellar-sdk';
import { describeError, loadRegistry, networkPassphrase } from './registry.js';
import { ingestCycle } from './ingest.js';
import { countIssuesByContributor, serializeUnregisteredContributors } from './counts.js';
import {
  assertNonOverlappingCycleWindow,
  buildManifest,
  buildManifestSummaryMarkdown,
  computePayouts,
  readLastManifestWindow,
  writeManifestFile,
} from './manifest.js';
import { buildMerkleRoot } from './merkle.js';
import {
  DEFAULT_MAX_FEE,
  createRelayContextForRun,
  queryCycleInfo,
  relayCycleRoot,
  simulateCycleRoot,
} from './relay.js';
import {
  blockingSeveritiesLabel,
  formatFinding,
  formatSymlink,
  isBlocking,
  parseSeverityThreshold,
  renderFindingsSummaryMarkdown,
  renderSymlinksSummaryMarkdown,
  scanRepository,
  symlinkSeverity,
  type Severity,
} from './scanner.js';

/**
 * Orchestrator:
 *   1. Validate inputs + contributor registry (fail loudly on any malformed entry).
 *   2. Determine the cycle window — the last committed manifest's `generatedAt`
 *      (this repo's audit trail, the source of truth), or the `since` input for
 *      cycle 0 / dry runs. get_cycle_info is used only as a sanity check.
 *   3. Crawl merged PRs across every repo in the registry, resolve closing
 *      issues, count each contributor's distinct closed issues (summed across
 *      repos). No labels are read — any issue closed via a merged PR with a
 *      closing keyword qualifies.
 *   4. Compute payouts (floor formula over issue counts), dust remainder,
 *      Merkle root.
 *   5. Write the manifest to manifests/cycle-<id>.json as the audit trail —
 *      refusing to rewrite an existing manifest with different content.
 *   6. Unless dry-run: relay post_cycle_root via Soroban RPC and confirm it
 *      landed; print the tx to the job summary. With simulate_relay, steps 2-5
 *      run against the chain exactly as in a real run, but post_cycle_root is
 *      only simulated (success + resource fee reported) and never submitted.
 */

class ActionError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'ActionError';
  }
}

function parseStroops(input: string, name: string): bigint {
  if (!/^\d+$/.test(input)) {
    throw new ActionError(`${name} must be a non-negative integer string (stroops), got '${input}'`);
  }
  const value = BigInt(input);
  if (value <= 0n) {
    throw new ActionError(`${name} must be greater than 0, got '${input}'`);
  }
  return value;
}

function parseCycleId(input: string): number {
  if (!/^\d+$/.test(input)) {
    throw new ActionError(`cycle_id must be a non-negative integer string, got '${input}'`);
  }
  const value = Number(input);
  if (!Number.isSafeInteger(value)) {
    throw new ActionError(`cycle_id is out of the safe integer range: '${input}'`);
  }
  return value;
}

function parseSince(input: string): string {
  if (Number.isNaN(Date.parse(input))) {
    throw new ActionError(`since must be a valid ISO 8601 timestamp, got '${input}'`);
  }
  return input;
}

async function main(): Promise<void> {
  const poolAmount = parseStroops(core.getInput('cycle_pool_amount', { required: true }).trim(), 'cycle_pool_amount');
  const dryRun = core.getBooleanInput('dry_run');
  const simulateRelay = core.getBooleanInput('simulate_relay');
  const configPath = core.getInput('config_path') || '.github/splitstream.yml';
  const manifestDir = core.getInput('manifest_dir') || 'manifests';
  const rpcUrlInput = core.getInput('rpc_url');
  const cycleIdInput = core.getInput('cycle_id');
  const sinceInput = core.getInput('since');
  const malwareScan = core.getInput('malware_scan').trim() !== 'false';
  let scanThreshold: Severity;
  try {
    scanThreshold = parseSeverityThreshold(core.getInput('malware_scan_severity_threshold'));
  } catch (error) {
    throw new ActionError((error as Error).message);
  }
  const maxFee = parseStroops(
    core.getInput('max_fee').trim() || DEFAULT_MAX_FEE.toString(),
    'max_fee',
  );
  const excludeAuthorsInput = core.getInput('exclude_authors');
  const excludedAuthors = excludeAuthorsInput
    .split(',')
    .map((handle) => handle.trim())
    .filter((handle) => handle !== '');

  const githubToken = process.env.GITHUB_TOKEN;
  if (githubToken === undefined || githubToken === '') {
    throw new ActionError('GITHUB_TOKEN environment variable is required');
  }
  if (dryRun && simulateRelay) {
    throw new ActionError(
      'dry_run and simulate_relay cannot both be true: dry_run skips every RPC call, ' +
        'simulate_relay needs them to simulate post_cycle_root; pick one',
    );
  }
  const oracleSecret = process.env.ORACLE_SECRET_KEY;
  if (!dryRun && (oracleSecret === undefined || oracleSecret === '')) {
    throw new ActionError('ORACLE_SECRET_KEY environment variable is required unless dry_run=true');
  }

  // --- malware protection scan ---
  if (malwareScan) {
    const scan = scanRepository(process.cwd());
    const findings = scan.findings;
    for (const finding of findings) {
      const line = formatFinding(finding);
      if (isBlocking(finding, scanThreshold)) core.error(line);
      else core.warning(line);
    }
    // Symlinks are reported, never followed: a link to an external target is
    // surfaced for review instead of being silently skipped or scanned.
    for (const symlink of scan.symlinks) {
      const line = formatSymlink(symlink);
      if (symlinkSeverity(symlink) === 'medium') core.warning(line);
      else core.notice(line);
    }
    const blocking = findings.filter((finding) => isBlocking(finding, scanThreshold));
    const blockingLabel = blockingSeveritiesLabel(scanThreshold);
    if (process.env.GITHUB_STEP_SUMMARY) {
      const sections = [renderFindingsSummaryMarkdown(findings, 50, scanThreshold)];
      const symlinkSummary = renderSymlinksSummaryMarkdown(scan.symlinks);
      if (symlinkSummary !== '') sections.push(symlinkSummary);
      await core.summary.addRaw(sections.join('\n\n'), true).write();
    }
    if (blocking.length > 0) {
      throw new ActionError(
        `malware scan failed with ${blocking.length} ${blockingLabel} finding(s) ` +
          `(malware_scan_severity_threshold=${scanThreshold}); fix them or set malware_scan=false to bypass`,
      );
    }
    core.info(
      `malware scan OK: ${findings.length} non-blocking finding(s) below ${scanThreshold} severity, ` +
        `${scan.symlinks.length} symbolic link(s) reported`,
    );
  } else {
    core.warning('malware_scan=false: skipping malware protection scan');
  }

  // --- registry (fail loudly on malformed entries; never skip) ---
  const registry = loadRegistry(configPath);
  core.info(
    `registry OK: ${registry.contributors.length} contributor(s), ${registry.repos.length} repo(s), network=${registry.network}`,
  );

  // --- relay context (never constructed during dry-run) ---
  const relayContext = createRelayContextForRun({
    dryRun,
    rpcUrlInput,
    network: registry.network,
    vaultContract: registry.vaultContract,
    oracleSecret,
  });

  // --- cycle boundary ---
  let cycleId: number;
  let sinceIso: string;

  if (dryRun) {
    if (sinceInput === '') throw new ActionError('`since` input is required in dry-run mode');
    if (cycleIdInput === '') throw new ActionError('`cycle_id` input is required in dry-run mode');
    sinceIso = parseSince(sinceInput);
    cycleId = parseCycleId(cycleIdInput);
    // Even a dry run must not start before the last committed boundary:
    // that window overlaps the previous cycle and could double-count PRs.
    assertNonOverlappingCycleWindow(sinceIso, readLastManifestWindow(manifestDir));
    core.info(`dry-run: cycle #${cycleId}, window since ${sinceIso} (no on-chain queries)`);
  } else {
    const { server, vault, keypair, rpcUrl } = relayContext!;

    const manifestWindow = readLastManifestWindow(manifestDir);
    if (sinceInput !== '') {
      // The audit trail defines the boundary, but an explicitly supplied
      // `since` that precedes it signals an overlapping window — fail loudly
      // instead of silently ignoring it.
      assertNonOverlappingCycleWindow(parseSince(sinceInput), manifestWindow);
    }
    if (manifestWindow !== null) {
      // The committed audit trail is the source of truth: the contract has no
      // "latest cycle" call, so chain state cannot define the window.
      cycleId = manifestWindow.cycleId + 1;
      sinceIso = manifestWindow.generatedAt;
      core.info(
        `last committed cycle manifest: #${manifestWindow.cycleId} (generated ${sinceIso}); ` +
          `new cycle #${cycleId} window starts ${sinceIso}`,
      );

      // Sanity check ONLY — never the primary source of truth. The relay for
      // the manifest's cycle should have landed with a matching posted_at.
      try {
        const onChain = await queryCycleInfo(
          server,
          vault,
          keypair.publicKey(),
          networkPassphrase(registry.network),
          manifestWindow.cycleId,
          rpcUrl,
        );
        if (onChain === null) {
          core.warning(
            `sanity check: get_cycle_info(${manifestWindow.cycleId}) returned no cycle on-chain even though ` +
              `cycle-${manifestWindow.cycleId}.json is committed — that cycle's relay may never have landed; ` +
              `proceeding with the committed manifest window`,
          );
        } else {
          const postedIso = new Date(onChain.postedAt * 1000).toISOString();
          const driftSecs = Math.abs(onChain.postedAt - Date.parse(sinceIso) / 1000);
          if (driftSecs > 3600) {
            core.warning(
              `sanity check: on-chain posted_at (${postedIso}) differs from the committed manifest's ` +
                `generatedAt (${sinceIso}) by ${Math.round(driftSecs / 60)} min; using the committed manifest timestamp`,
            );
          } else {
            core.info(
              `sanity check OK: get_cycle_info(${manifestWindow.cycleId}) posted_at ${postedIso} matches the committed manifest`,
            );
          }
        }
      } catch (err) {
        core.warning(
          `sanity check skipped — could not read get_cycle_info(${manifestWindow.cycleId}) via ${rpcUrl}: ` +
            `${describeError(err)}; proceeding with the committed manifest window`,
        );
      }
    } else {
      core.warning(
        `no committed cycle manifest found in '${manifestDir}'; falling back to \`since\`/\`cycle_id\` inputs (cycle 0)`,
      );
      if (sinceInput === '') throw new ActionError('`since` input is required when no previous cycle manifest exists');
      if (cycleIdInput === '') throw new ActionError('`cycle_id` input is required when no previous cycle manifest exists');
      sinceIso = parseSince(sinceInput);
      cycleId = parseCycleId(cycleIdInput);
    }
  }

  // --- ingestion + issue counts ---
  const octokit = getOctokit(githubToken);
  const { contributions, mergedPrCount, revertedPrs, warnings } = await ingestCycle(
    octokit,
    registry.repos,
    sinceIso,
  );
  for (const warning of warnings) core.warning(warning);
  core.info(
    `ingested ${mergedPrCount} merged PR(s) in window; ${contributions.length} (PR, issue) contribution(s) with closing references`,
  );
  if (revertedPrs.length > 0) {
    // Counts are never reduced by a revert — the policy is documented in
    // docs/how-it-works.md and src/counts.ts. Surface every revert loudly so
    // the decision to leave the count in place is visible in the run log.
    core.warning(
      `revert PR(s) merged in this window — per policy a revert never un-counts the issues it undoes; ` +
        `counts below are unchanged (see docs/how-it-works.md):`,
    );
    for (const pr of revertedPrs) {
      core.warning(`  - ${pr.owner}/${pr.repo}#${pr.number} by ${pr.author} ("${pr.title}")`);
    }
  }

  const { countsByGithub, unregistered, excluded, warnings: countWarnings } =
    countIssuesByContributor(contributions, registry, { excludedAuthors });
  for (const warning of countWarnings) core.warning(warning);
  if (excluded.length > 0) {
    core.info(
      `excluded PR authors (via exclude_authors): ${excluded
        .map((entry) => `${entry.github}=${entry.issues}`)
        .join(', ')}`,
    );
  }
  if (unregistered.length > 0) {
    core.warning(
      `unregistered PR authors are NOT paid this cycle; add them to ${configPath} before the next cycle:`,
    );
    for (const entry of unregistered) {
      core.warning(`  - ${entry.github}: ${entry.issues} issue(s) (${entry.repos.join(', ')})`);
    }
  }
  core.info(
    `issues counted: ${[...countsByGithub.entries()].map(([g, c]) => `${g}=${c}`).join(', ') || '(none)'}`,
  );

  // Structured output for tooling and summaries: sorted, deduplicated list of
  // PR authors who closed issues but are not in the registry. Always set — an
  // empty array when every author is registered — alongside the warning logs
  // emitted above.
  core.setOutput('unregistered_contributors', serializeUnregisteredContributors(unregistered));

  // --- payouts + manifest + merkle ---
  const payouts = computePayouts(countsByGithub, registry, poolAmount);
  const merkle = buildMerkleRoot(
    payouts.entries.map((entry) => ({ stellar: entry.stellar, amount: BigInt(entry.amount) })),
  );
  const merkleRootHex = merkle.root.toString('hex');
  const manifest = buildManifest({
    cycleId,
    poolAmount: poolAmount.toString(),
    totalIssuesClosed: payouts.totalIssuesClosed,
    entries: payouts.entries,
    dustRemainder: payouts.dustRemainder,
    merkleRoot: merkleRootHex,
    merkle,
  });

  // A simulated relay posts nothing on-chain, so its manifest must never be
  // mistaken for the audit trail: it gets the same never-counted .dry-run name.
  const postsRoot = !dryRun && !simulateRelay;
  const { path: manifestPath, wrote } = writeManifestFile({ manifestDir, manifest, dryRun: !postsRoot });
  core.info(
    wrote
      ? `wrote distribution manifest to ${manifestPath}`
      : `manifest ${manifestPath} already matches the computed distribution; audit trail left untouched`,
  );
  core.info(
    `pool=${manifest.poolAmount} stroops, totalIssuesClosed=${manifest.totalIssuesClosed}, ` +
      `dustRemainder=${manifest.dustRemainder} stroops (left in vault), merkleRoot=${merkleRootHex}`,
  );
  core.info(buildManifestSummaryMarkdown(manifest, { manifestPath, dryRun: !postsRoot }));

  core.setOutput('cycle_id', String(cycleId));
  core.setOutput('manifest_path', manifestPath);
  core.setOutput('merkle_root', merkleRootHex);
  core.setOutput('dust_remainder', manifest.dustRemainder);
  core.setOutput('dry_run', String(!postsRoot));
  core.setOutput('relay_simulated', String(simulateRelay));

  // --- relay (skip in dry-run) ---
  if (dryRun) {
    core.info('dry_run=true: skipping on-chain relay — manifest and Merkle root computed only');
    return;
  }

  const { server, vault, keypair } = relayContext!;
  const totalAmount = payouts.entries.reduce((sum, entry) => sum + BigInt(entry.amount), 0n);

  if (simulateRelay) {
    const simulation = await simulateCycleRoot({
      server,
      vault,
      keypair,
      expectedOracleAccount: registry.oracleAccount,
      expectedVaultContract: registry.vaultContract,
      networkPassphrase: networkPassphrase(registry.network),
      cycleId,
      root: merkle.root,
      totalAmount,
      rpcUrl: relayContext!.rpcUrl,
    });
    core.info(
      `simulate_relay=true: post_cycle_root(${cycleId}) simulation succeeded — NOT submitted, nothing posted on-chain ` +
        `(minResourceFee=${simulation.minResourceFee} stroops, estimatedFee=${simulation.estimatedFee} stroops, ` +
        `latestLedger=${simulation.latestLedger})`,
    );
    core.setOutput('simulated_resource_fee', simulation.minResourceFee);
    await core.summary
      .addHeading('Relay simulated (not submitted)')
      .addTable([
        ['cycle', 'total_amount', 'min resource fee', 'estimated fee', 'latest ledger'],
        [
          String(cycleId),
          totalAmount.toString(),
          simulation.minResourceFee,
          simulation.estimatedFee,
          String(simulation.latestLedger),
        ],
      ])
      .addRaw(`Merkle root: \`${merkleRootHex}\` — manifest: \`${manifestPath}\` (not committed)`)
      .write();
    return;
  }

  const feeBumpSecret = process.env.FEE_BUMP_SECRET_KEY;
  const feeBumpKeypair = feeBumpSecret !== undefined && feeBumpSecret !== '' ? Keypair.fromSecret(feeBumpSecret) : undefined;
  const relayResult = await relayCycleRoot({
    server,
    vault,
    keypair,
    expectedOracleAccount: registry.oracleAccount,
    expectedVaultContract: registry.vaultContract,
    networkPassphrase: networkPassphrase(registry.network),
    cycleId,
    root: merkle.root,
    totalAmount,
    feeBumpKeypair,
    maxFee,
    rpcUrl: relayContext!.rpcUrl,
  });
  core.info(
    `relayed merkle root on-chain: tx=${relayResult.hash} status=${relayResult.status} ledger=${relayResult.ledger}`,
  );
  const summary = core.summary
    .addHeading('Cycle closed on-chain')
    .addTable([
      ['cycle', 'tx hash', 'status', 'ledger'],
      [String(cycleId), relayResult.hash, relayResult.status, String(relayResult.ledger)],
    ])
    .addRaw(buildManifestSummaryMarkdown(manifest, { manifestPath, dryRun }));

  if (unregistered.length > 0) {
    summary
      .addHeading('Unregistered PR authors (not paid)')
      .addTable([
        ['github', 'issues closed', 'repos'],
        ...unregistered.map((entry) => [
          entry.github,
          String(entry.issues),
          entry.repos.join(', '),
        ]),
      ])
      .addRaw('Add them to the registry before the next cycle to be paid.');
  }

  const uniqueWarnings = deduplicateWarnings(warnings);
  if (uniqueWarnings.length > 0) {
    summary.addHeading('Ingestion warnings').addList(uniqueWarnings);
  }

  await summary.write();
}

/** Deduplicates ingestion warning strings while preserving first-seen order. */
export function deduplicateWarnings(warnings: readonly string[]): string[] {
  const seen = new Set<string>();
  const unique: string[] = [];
  for (const warning of warnings) {
    if (!seen.has(warning)) {
      seen.add(warning);
      unique.push(warning);
    }
  }
  return unique;
}

async function run(): Promise<void> {
  try {
    await main();
  } catch (err) {
    const message = describeError(err);
    core.setFailed(message);
    process.exitCode = 1;
  }
}

void run();