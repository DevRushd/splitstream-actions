import { execFileSync } from 'node:child_process';
import { lstatSync, readFileSync, realpathSync } from 'node:fs';
import { dirname, isAbsolute, relative, resolve, sep } from 'node:path';
import {
  DEFAULT_IGNORE,
  type Finding,
  type ScanOptions,
  type SymlinkReport,
  classifySymlink,
  isIgnored,
  isInsideRoot,
  scanRepository,
  scanText,
} from './scanner.js';

/**
 * Incremental diff scanning for pull requests.
 *
 * `scanRepositoryIncremental()` takes the diff between a base and a head
 * revision and scans only the files that still exist at head. Deleted files
 * are never read, renamed and copied files are scanned at their new path, and
 * symbolic links become symlink reports instead of being followed. Full-tree
 * scanning stays the default; this is opt-in through `--incremental`.
 *
 * When the diff cannot be taken — a shallow clone without the base commit, a
 * missing revision, or no merge base — the scan falls back to a full-tree scan
 * and records why. A scan is never silently narrowed.
 */

export type ChangeStatus =
  | 'added'
  | 'modified'
  | 'deleted'
  | 'renamed'
  | 'copied'
  | 'type-changed'
  | 'unknown';

/** One path from `git diff --name-status`. */
export interface ChangedFile {
  /** Repository-relative path at head (a deleted file keeps its last path). */
  path: string;
  status: ChangeStatus;
  /** Previous repository-relative path, for renames and copies. */
  previousPath?: string;
}

const STATUS_BY_LETTER: Record<string, ChangeStatus> = {
  A: 'added',
  M: 'modified',
  D: 'deleted',
  R: 'renamed',
  C: 'copied',
  T: 'type-changed',
};

/**
 * Parses `git diff --name-status -z` output. Each entry is `STATUS\0path\0`,
 * except renames and copies which carry the old path first:
 * `R100\0old\0new\0`. Statuses outside A/M/D/R/C/T (unmerged, unknown) map to
 * `unknown` and are skipped by the scanner rather than guessed at.
 */
export function parseDiffNameStatus(output: string): ChangedFile[] {
  const tokens = output.split('\0');
  const files: ChangedFile[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const status = tokens[i];
    if (status === undefined || status === '') continue;
    const kind = STATUS_BY_LETTER[(status[0] ?? '').toUpperCase()] ?? 'unknown';
    if (kind === 'renamed' || kind === 'copied') {
      const previousPath = tokens[++i];
      const path = tokens[++i];
      if (previousPath === undefined || path === undefined) break;
      files.push({ path, status: kind, previousPath });
    } else {
      const path = tokens[++i];
      if (path === undefined) break;
      files.push({ path, status: kind });
    }
  }
  return files;
}

export interface DiffResult {
  /** False when git could not produce a usable diff; `reason` says why. */
  ok: boolean;
  reason?: string;
  /** Files changed between the merge base and head (empty diff is valid). */
  files: ChangedFile[];
}

function git(repoDir: string, args: string[]): string {
  return execFileSync('git', ['-C', repoDir, '--no-pager', ...args], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 64 * 1024 * 1024,
  });
}

function resolveRevision(repoDir: string, revision: string): string | undefined {
  try {
    const sha = execFileSync(
      'git',
      ['-C', repoDir, 'rev-parse', '--verify', '--quiet', '--end-of-options', `${revision}^{commit}`],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] },
    ).trim();
    return sha === '' ? undefined : sha;
  } catch {
    return undefined;
  }
}

/**
 * Collects the changed files for a base/head pair using the merge base, which
 * is the right comparison for a pull request: changes that landed on the base
 * branch after the branch point do not count as PR changes. Every failure mode
 * (missing base or head, shallow clone with no merge base, git error) is
 * reported as `ok: false` with a reason so the caller can fall back.
 */
export function gitChangedFiles(repoDir: string, base: string, head = 'HEAD'): DiffResult {
  const baseSha = resolveRevision(repoDir, base);
  if (baseSha === undefined) {
    return {
      ok: false,
      reason: `base revision "${base}" is not available in this checkout (shallow clone or missing fetch)`,
      files: [],
    };
  }
  const headSha = resolveRevision(repoDir, head);
  if (headSha === undefined) {
    return {
      ok: false,
      reason: `head revision "${head}" is not available in this checkout (shallow clone or missing fetch)`,
      files: [],
    };
  }
  let mergeBase: string;
  try {
    mergeBase = git(repoDir, ['merge-base', baseSha, headSha]).trim();
  } catch {
    return {
      ok: false,
      reason: `no merge base between "${base}" and "${head}" (shallow clone or unrelated history)`,
      files: [],
    };
  }
  if (mergeBase === '') {
    return { ok: false, reason: `no merge base between "${base}" and "${head}"`, files: [] };
  }
  try {
    const output = git(repoDir, [
      'diff',
      '--name-status',
      '-z',
      '--find-renames',
      '--find-copies',
      mergeBase,
      headSha,
      '--',
    ]);
    return { ok: true, files: parseDiffNameStatus(output) };
  } catch (error) {
    return { ok: false, reason: `git diff failed: ${(error as Error).message}`, files: [] };
  }
}

/**
 * Normalizes a diff path to a repository-relative, '/'-separated path.
 * Returns undefined for absolute paths, drive-qualified paths, and paths that
 * climb out of the repository (`..`), so a hostile diff cannot redirect the
 * scan outside the workspace.
 */
export function normalizeRepoPath(path: string): string | undefined {
  const posix = path.split('\\').join('/');
  if (posix === '' || isAbsolute(posix) || /^[A-Za-z]:\//.test(posix)) return undefined;
  const segments: string[] = [];
  for (const segment of posix.split('/')) {
    if (segment === '' || segment === '.') continue;
    if (segment === '..') {
      if (segments.length === 0) return undefined;
      segments.pop();
      continue;
    }
    segments.push(segment);
  }
  return segments.length === 0 ? undefined : segments.join('/');
}

/** A changed path that incremental scanning did not read, and why. */
export interface SkippedChange {
  path: string;
  status: ChangeStatus;
  reason: string;
}

export interface ChangedScanResult {
  findings: Finding[];
  symlinks: SymlinkReport[];
  skipped: SkippedChange[];
}

/**
 * Scans the changed files that still exist at head. Deleted files, ignored
 * paths, paths escaping the repository, missing paths, oversized files, and
 * binaries are skipped with a recorded reason. Symlinks are classified and
 * reported, never followed, so a link to an external target cannot make the
 * scan read outside the repository.
 */
export function scanChangedFiles(
  repoDir: string,
  changed: ChangedFile[],
  options: ScanOptions = {},
): ChangedScanResult {
  const rootAbs = resolve(repoDir);
  let rootReal: string;
  try {
    rootReal = realpathSync(rootAbs);
  } catch {
    rootReal = rootAbs;
  }
  const ignores = [...DEFAULT_IGNORE, ...(options.ignore ?? [])];
  const maxBytes = options.maxFileBytes ?? 2 * 1024 * 1024;
  const findings: Finding[] = [];
  const symlinks: SymlinkReport[] = [];
  const skipped: SkippedChange[] = [];

  for (const file of changed) {
    const skip = (reason: string): void => {
      skipped.push({ path: file.path, status: file.status, reason });
    };
    if (file.status === 'deleted') {
      skip('deleted in the diff');
      continue;
    }
    if (file.status === 'unknown') {
      skip('unsupported diff status');
      continue;
    }
    const path = normalizeRepoPath(file.path);
    if (path === undefined) {
      skip('path escapes the repository');
      continue;
    }
    if (isIgnored(path, ignores)) {
      skip('ignored path');
      continue;
    }
    const abs = resolve(rootAbs, path);
    const rel = relative(rootAbs, abs);
    if (rel === '' || rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
      skip('path escapes the repository');
      continue;
    }
    // A changed path can sit under a directory symlink (e.g. `vendor -> /etc`).
    // Check the real path of its parent before any stat/read follows it.
    try {
      if (!isInsideRoot(rootReal, realpathSync(dirname(abs)))) {
        skip('path escapes the repository');
        continue;
      }
    } catch {
      // Missing parent: reported as not present at head below.
    }
    let stat;
    try {
      stat = lstatSync(abs);
    } catch {
      skip('not present at head');
      continue;
    }
    if (stat.isSymbolicLink()) {
      const report = classifySymlink(rootAbs, path);
      if (report === undefined) skip('symlink could not be inspected');
      else symlinks.push(report);
      continue;
    }
    if (!stat.isFile()) {
      skip('not a regular file');
      continue;
    }
    if (stat.size > maxBytes) {
      skip(`larger than ${maxBytes} bytes`);
      continue;
    }
    const content = readFileSync(abs, 'utf8');
    if (content.includes('\u0000')) {
      skip('binary file');
      continue;
    }
    findings.push(...scanText(path, content, options));
  }

  return { findings, symlinks, skipped };
}

export interface IncrementalScanOptions extends ScanOptions {
  /** Base revision for the diff (for pull requests, the PR base SHA). */
  base: string;
  /** Head revision for the diff. Default `HEAD`. */
  head?: string;
}

export interface IncrementalScanResult {
  /**
   * `incremental` when the diff was taken, `full` when the scan fell back to
   * the whole tree (see `fallbackReason`).
   */
  mode: 'incremental' | 'full';
  base: string;
  head: string;
  /** Changed files from the diff, including deleted ones. Empty on fallback. */
  changed: ChangedFile[];
  findings: Finding[];
  symlinks: SymlinkReport[];
  skipped: SkippedChange[];
  fallbackReason?: string;
}

/**
 * Incremental mode entry point: scan only the files changed between `base` and
 * `head`. When the diff is unavailable the scan widens to the full tree and
 * says why, because a narrower scan that silently misses files is worse than a
 * slower complete one.
 */
export function scanRepositoryIncremental(
  repoDir: string,
  options: IncrementalScanOptions,
): IncrementalScanResult {
  const head = options.head ?? 'HEAD';
  const diff = gitChangedFiles(repoDir, options.base, head);
  if (!diff.ok) {
    const full = scanRepository(repoDir, options);
    return {
      mode: 'full',
      base: options.base,
      head,
      changed: [],
      findings: full.findings,
      symlinks: full.symlinks,
      skipped: [],
      fallbackReason: diff.reason ?? 'git diff unavailable',
    };
  }
  return {
    mode: 'incremental',
    base: options.base,
    head,
    changed: diff.files,
    ...scanChangedFiles(repoDir, diff.files, options),
  };
}
