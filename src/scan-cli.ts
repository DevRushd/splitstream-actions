import * as core from '@actions/core';
import { writeFileSync } from 'node:fs';
import process from 'node:process';
import { type IncrementalScanResult, scanRepositoryIncremental } from './incremental.js';
import { type CliArgs, parseScanArgs } from './scan-args.js';
import { toSarif } from './sarif.js';
import {
  type Finding,
  type ScanResult,
  type SymlinkReport,
  formatFinding,
  formatSymlink,
  isBlocking,
  renderFindingsJson,
  renderFindingsSummaryMarkdown,
  renderSymlinksSummaryMarkdown,
  scanGitHistory,
  scanRepository,
  symlinkSeverity,
} from './scanner.js';

/**
 * Standalone runner for the malware scanner.
 *
 *   npm run scan -- [root] [--history[=<range>]] [--sarif <file>] [--format text|json]
 *                   [--output <path>] [--incremental --base <rev> [--head <rev>]]
 *
 * Full-tree mode (the default) scans the working tree. `--incremental` scans
 * only files changed between `--base` and `--head` (default `HEAD`), which is
 * what the pull-request CI job uses; deleted files are skipped, renamed and
 * copied files are scanned at their new path. If the diff cannot be taken
 * (missing revision, shallow clone, no merge base), the scan falls back to the
 * full tree and says why. Symbolic links are reported in both modes and are
 * never followed. `--history` also scans every line ever added in git history
 * (default: all refs), so a secret that was later deleted is still reported.
 * `--sarif <file>` writes findings as SARIF 2.1.0 for GitHub code scanning.
 * `--format json` prints a JSON report ({ version, total, blocking, findings[],
 * symlinks[] }, each finding with file, line, rule, severity, message) to
 * stdout instead of annotations; `symlinks` is present only when links were
 * found. Status lines then go to stderr. `--output <path>` also writes the
 * JSON report to <path> (any format). Exits 1 when any high or critical
 * finding is present; low/medium findings and symlink reports are annotations
 * only. When running in GitHub Actions, markdown tables of findings and
 * symlinks are also written to the job summary (`core.summary`).
 */
let args: CliArgs;
try {
  args = parseScanArgs(process.argv.slice(2), process.cwd());
} catch (error) {
  console.error(`scan: ${(error as Error).message}`);
  console.error(
    'usage: scan [root] [--history[=<range>]] [--sarif <file>] [--format text|json] ' +
      '[--output <path>] [--incremental --base <rev> [--head <rev>]]',
  );
  process.exit(2);
}
const json = args.format === 'json';
// In JSON mode stdout carries only the report; status lines go to stderr.
const status = json ? console.error : console.log;

const findings: Finding[] = [];
let symlinks: SymlinkReport[] = [];
let scope = args.root;

if (args.incremental === true) {
  const head = args.head ?? 'HEAD';
  const base = args.base!;
  const incremental: IncrementalScanResult = scanRepositoryIncremental(args.root, { base, head });
  findings.push(...incremental.findings);
  symlinks = incremental.symlinks;
  for (const skipped of incremental.skipped) {
    status(`scan: skipped ${skipped.path} (${skipped.status}): ${skipped.reason}`);
  }
  if (incremental.mode === 'full') {
    console.error(
      `scan: incremental diff unavailable (${incremental.fallbackReason}); ` +
        'falling back to a full-tree scan',
    );
    scope = `${args.root} (full tree, incremental fallback)`;
  } else {
    scope = `${args.root} (incremental: ${incremental.changed.length} changed file(s) from ${base}..${head})`;
    if (incremental.changed.length === 0) {
      status(`scan: no files changed between ${base} and ${head}; nothing to scan`);
    }
  }
} else {
  const result: ScanResult = scanRepository(args.root);
  findings.push(...result.findings);
  symlinks = result.symlinks;
}

if (args.history) {
  findings.push(...scanGitHistory(args.root, args.range ? { range: args.range } : {}));
  scope += ' + git history';
}
const blocking = findings.filter((finding) => isBlocking(finding));

if (json) {
  process.stdout.write(renderFindingsJson(findings, symlinks));
} else {
  for (const finding of findings) {
    const level = isBlocking(finding) ? 'error' : 'warning';
    console.log(
      `::${level} file=${finding.file},line=${finding.line},title=${finding.rule}::${formatFinding(finding)}`,
    );
  }
  for (const symlink of symlinks) {
    const level = symlinkSeverity(symlink) === 'medium' ? 'warning' : 'notice';
    console.log(`::${level} file=${symlink.path},title=symlink::${formatSymlink(symlink)}`);
  }
}

if (args.output !== undefined) {
  writeFileSync(args.output, renderFindingsJson(findings, symlinks));
}

if (args.sarif) {
  writeFileSync(args.sarif, `${JSON.stringify(toSarif(findings, undefined, symlinks), null, 2)}\n`);
  status(`wrote SARIF to ${args.sarif}`);
}

if (process.env.GITHUB_STEP_SUMMARY) {
  const sections = [renderFindingsSummaryMarkdown(findings)];
  const symlinkSummary = renderSymlinksSummaryMarkdown(symlinks);
  if (symlinkSummary !== '') sections.push(symlinkSummary);
  await core.summary.addRaw(sections.join('\n\n'), true).write();
}

if (blocking.length > 0) {
  console.error(`malware scan failed: ${blocking.length} high/critical finding(s) in ${scope}`);
  process.exitCode = 1;
} else {
  status(
    `malware scan OK: ${findings.length} low/medium finding(s), ` +
      `${symlinks.length} symbolic link(s) in ${scope}`,
  );
}
