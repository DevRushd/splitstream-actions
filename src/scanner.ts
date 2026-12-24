import { execFileSync } from 'node:child_process';
import { lstatSync, readdirSync, readFileSync, readlinkSync, realpathSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';

/**
 * Malware protection scanner.
 *
 * Static, dependency-free scan of repository files for common malicious
 * patterns: leaked credentials, obfuscated code execution, download-and-run
 * shell payloads, reverse shells, cryptominers, remote code loading, and
 * Unicode bidi-control characters used to hide code. Findings carry a
 * severity; callers decide the policy via a severity threshold (by default
 * the Action fails on high/critical; `malware_scan_severity_threshold` moves
 * the bar).
 */

export type Severity = 'low' | 'medium' | 'high' | 'critical';

export interface Finding {
  file: string;
  line: number;
  rule: string;
  severity: Severity;
  message: string;
  snippet: string;
  /** Commit the finding was introduced in (history scans only). */
  commit?: string;
}

export interface ScanRule {
  id: string;
  severity: Severity;
  message: string;
  pattern: RegExp;
}

export interface ScanOptions {
  /** Extra path substrings (relative, '/'-normalized) to skip. */
  ignore?: string[];
  /** Maximum file size to read, in bytes. Default 2 MiB. */
  maxFileBytes?: number;
  /**
   * Maximum line length (chars) fed to the regex rules. Longer lines are
   * matched only up to this bound and reported with a `scan-limit` finding,
   * so pathological inputs cannot make matching unbounded. Default 10,000.
   */
  maxLineLength?: number;
  /**
   * Per-file time budget in milliseconds, checked between lines. When it is
   * exceeded the rest of the file is skipped and reported with a
   * `scan-timeout` finding. JavaScript regexes cannot be interrupted
   * mid-match, so this bounds total work per file rather than any single
   * match; the line-length cap bounds each match's input. Default 1,000.
   */
  maxScanMsPerFile?: number;
  /** Clock override for tests. Defaults to Date.now. */
  now?: () => number;
  /**
   * Hosts a committed `.npmrc` may point `registry=` / `@scope:registry=` at.
   * Defaults to DEFAULT_ALLOWED_REGISTRY_HOSTS.
   */
  allowedRegistryHosts?: string[];
  /** Enable high-entropy string detection. Default true. */
  entropy?: boolean;
}

/** Registries a committed `.npmrc` may point at without a finding. */
export const DEFAULT_ALLOWED_REGISTRY_HOSTS = [
  'registry.npmjs.org',
  'registry.yarnpkg.com',
  'npm.pkg.github.com',
];

/**
 * Files whose contents are expected to be full of hashes (integrity
 * checksums), so entropy detection is skipped for them.
 */
const ENTROPY_SKIP_FILES = new Set([
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'Cargo.lock',
  'go.sum',
]);

/** Paths the tree walk skips by default, before any caller-supplied ignore. */
export const DEFAULT_IGNORE = [
  '.git/',
  'node_modules/',
  'dist/',
  'target/',
  'src/scanner.ts',
  'test/scanner.test.ts',
  'test/scanner-extensions.test.ts',
  'test/incremental.test.ts',
  'test/symlinks.test.ts',
  'test/fixtures/',
];

export const SCAN_RULES: ScanRule[] = [
  {
    id: 'private-key',
    severity: 'critical',
    message: 'Embedded private key block',
    pattern: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/,
  },
  {
    id: 'stellar-secret-key',
    severity: 'critical',
    message: 'Hardcoded Stellar secret key (S... strkey)',
    pattern: /\bS[A-Z2-7]{55}\b/,
  },
  {
    id: 'github-token',
    severity: 'high',
    message: 'Hardcoded GitHub token',
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b/,
  },
  {
    id: 'aws-access-key',
    severity: 'high',
    message: 'Hardcoded AWS access key id',
    pattern: /\bAKIA[0-9A-Z]{16}\b/,
  },
  {
    id: 'slack-token',
    severity: 'high',
    message: 'Hardcoded Slack token',
    pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
  },
  {
    id: 'obfuscated-eval',
    severity: 'high',
    message: 'eval() over decoded or unescaped input',
    pattern: /\beval\s*\(\s*(?:atob|Buffer\.from|unescape|decodeURIComponent)\b/,
  },
  {
    id: 'new-function',
    severity: 'medium',
    message: 'Dynamic code construction with new Function()',
    pattern: /\bnew\s+Function\s*\(/,
  },
  {
    id: 'download-and-run',
    severity: 'critical',
    message: 'Downloaded content piped directly to a shell',
    pattern: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b/,
  },
  {
    id: 'base64-to-shell',
    severity: 'high',
    message: 'Base64-decoded payload piped to a shell',
    pattern: /\bbase64\s+(?:-d|--decode)[^\n|]*\|\s*(?:sh|bash|zsh)\b/,
  },
  {
    id: 'reverse-shell',
    severity: 'critical',
    message: 'Reverse shell indicator',
    pattern: /\/dev\/tcp\/|\bnc\s+-e\s+|\bbash\s+-i\s+>&/,
  },
  {
    id: 'crypto-miner',
    severity: 'high',
    message: 'Cryptominer indicator',
    pattern: /stratum\+tcp:\/\/|\bxmrig\b|\bcoinhive\b|\bcryptonight\b/i,
  },
  {
    id: 'remote-require',
    severity: 'high',
    message: 'Code loaded at runtime from a remote URL',
    pattern: /\b(?:require|import)\s*\(\s*['"]https?:\/\//,
  },
  {
    // exec/execFile/spawn (and their *Sync forms) called with a command built
    // by interpolation — a template literal containing `${...}` or a string
    // concatenated with `+` — and `shell: true` on the same line. The shell
    // re-parses the interpolated value, so untrusted input becomes commands.
    // The template branch uses a lookahead plus a single `[^`]*` run so
    // matching stays linear on long lines.
    id: 'shell-injection',
    severity: 'high',
    message: 'child_process call with shell: true and an interpolated command (command injection)',
    pattern:
      /\b(?:exec|execFile|spawn)(?:Sync)?\s*\(\s*(?:`(?=[^`]*\$\{)[^`]*`|['"][^'"]*['"]\s*\+)[^\n]*?\bshell\s*:\s*true\b/,
  },
  {
    id: 'bidi-control',
    severity: 'medium',
    message: 'Unicode bidirectional control character can hide code',
    pattern: /[\u202A-\u202E\u2066-\u2069\u200E\u200F]/,
  },
  {
    id: 'hardcoded-secret',
    severity: 'medium',
    message: 'Hardcoded secret-looking assignment',
    pattern: /\b(?:password|passwd|api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['"][^'"]{8,}['"]/i,
  },
];

/** Shannon entropy of a string, in bits per character. */
export function shannonEntropy(value: string): number {
  if (value.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const HEX_TOKEN = /^[0-9a-fA-F]+$/;
// '/' is deliberately excluded so URL paths split into short segments.
const BASE64_TOKEN = /[A-Za-z0-9+_-]{32,}={0,2}/g;
/** Minimum entropy (bits/char) for a base64-ish token of 32+ chars. */
const BASE64_ENTROPY_THRESHOLD = 4.5;
/**
 * Hex blobs look identical to hashes (commit SHAs, WASM/Merkle digests), so
 * they are only flagged on a line that also names a credential.
 */
const HEX_MIN_LENGTH = 32;
const HEX_ENTROPY_THRESHOLD = 3.0;
const CREDENTIAL_KEYWORD = /(?:secret|passw(?:or)?d|api[_-]?key|private[_-]?key|token|credential|auth)/i;

/**
 * Returns the first long, random-looking base64 or hex token on a line, or
 * undefined. Credentials that match no fixed token pattern are still
 * statistically random; plain identifiers, words, and paths are not.
 */
export function findHighEntropyToken(line: string): string | undefined {
  BASE64_TOKEN.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = BASE64_TOKEN.exec(line)) !== null) {
    const token = match[0].replace(/=+$/, '');
    if (HEX_TOKEN.test(token)) {
      if (
        token.length >= HEX_MIN_LENGTH &&
        CREDENTIAL_KEYWORD.test(line) &&
        shannonEntropy(token) >= HEX_ENTROPY_THRESHOLD
      ) {
        return token;
      }
      continue;
    }
    // Require mixed character classes so long identifiers/paths do not match.
    const classes =
      Number(/[a-z]/.test(token)) + Number(/[A-Z]/.test(token)) + Number(/[0-9]/.test(token));
    if (classes < 3) continue;
    if (shannonEntropy(token) >= BASE64_ENTROPY_THRESHOLD) return token;
  }
  return undefined;
}

const NPMRC_REGISTRY_LINE = /^\s*(?:@[^:\s]+:)?registry\s*=\s*(\S+)/i;

/**
 * Flags `.npmrc` registry overrides that point at a host outside the
 * allowlist: a committed `.npmrc` silently redirects every `npm install`.
 */
export function scanNpmrc(
  file: string,
  content: string,
  allowedHosts: string[] = DEFAULT_ALLOWED_REGISTRY_HOSTS,
): Finding[] {
  const allowed = new Set(allowedHosts.map((h) => h.toLowerCase()));
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (/^\s*[#;]/.test(line)) continue;
    const match = NPMRC_REGISTRY_LINE.exec(line);
    if (!match) continue;
    let host: string;
    try {
      host = new URL(match[1]!).hostname.toLowerCase();
    } catch {
      host = '';
    }
    if (host !== '' && allowed.has(host)) continue;
    findings.push({
      file,
      line: i + 1,
      rule: 'npmrc-unknown-registry',
      severity: 'high',
      message: host
        ? `.npmrc registry override points to unknown host "${host}"`
        : '.npmrc registry override is not a valid URL',
      snippet: snippetOf(line),
    });
  }
  return findings;
}

function isNpmrc(file: string): boolean {
  return basename(file) === '.npmrc';
}

function snippetOf(line: string): string {
  const trimmed = line.trim();
  return trimmed.length > 160 ? `${trimmed.slice(0, 157)}...` : trimmed;
}

/** Minimum length of a suppression reason, after trimming. */
export const MIN_SUPPRESSION_REASON_LENGTH = 10;

interface ValidSuppression {
  valid: true;
  scope: 'line' | 'next-line';
  rule: string;
  reason: string;
}

type Suppression = ValidSuppression | { valid: false; problem: string };

const SUPPRESSION_MARKER = /\bsplitstream-scan-ignore(-next-line)?(?=[ \t]|$)[ \t]*([A-Za-z0-9][A-Za-z0-9-]*)?[ \t]*([^\n]*)$/;

/**
 * Parses an inline suppression comment on one line, if any:
 *
 *   <code>  // splitstream-scan-ignore <rule-id> -- <reason>
 *   // splitstream-scan-ignore-next-line <rule-id> -- <reason>
 *
 * The first form waives `<rule-id>` on its own line, the second on the line
 * right after it. Exactly one rule is waived per comment, and the reason is
 * mandatory (at least MIN_SUPPRESSION_REASON_LENGTH chars). Trailing block
 * comment closers (`*\/`, `-->`) are not part of the reason. A marker with no
 * rule id, an unknown rule id, no `--` before the reason, or a missing or
 * too-short reason suppresses nothing and is reported as
 * `invalid-suppression` (medium). The marker must be followed by whitespace
 * or end the line, so prose that merely mentions it is not a marker.
 */
function parseSuppression(line: string): Suppression | undefined {
  if (!line.includes('splitstream-scan-ignore')) return undefined;
  const match = SUPPRESSION_MARKER.exec(line);
  if (match === null) return undefined;
  const scope = match[1] === undefined ? 'line' : 'next-line';
  const rule = match[2] ?? '';
  const rest = (match[3] ?? '').replace(/\s*(?:\*\/|-->)\s*$/, '');
  if (rest !== '' && !rest.startsWith('--')) {
    return { valid: false, problem: 'Suppression comment must separate the reason with "--"' };
  }
  const reason = rest.replace(/^--/, '').trim();
  if (rule === '') {
    return { valid: false, problem: 'Suppression comment must name the rule id it waives' };
  }
  if (!SCAN_RULES.some((entry) => entry.id === rule) && !EXTRA_SUPPRESSIBLE_RULES.includes(rule)) {
    return { valid: false, problem: `Suppression comment names unknown rule "${rule}"` };
  }
  if (reason.length < MIN_SUPPRESSION_REASON_LENGTH) {
    return {
      valid: false,
      problem: `Suppression of ${rule} needs a reason ("-- <why this is safe>", at least ${MIN_SUPPRESSION_REASON_LENGTH} chars)`,
    };
  }
  return { valid: true, scope, rule, reason };
}

/**
 * Scans one text payload and returns every rule match.
 *
 * Matching is bounded (see ScanOptions): each line is truncated to
 * `maxLineLength` before the rules run, and a per-file deadline is checked
 * between lines. Hitting either bound produces a low-severity finding
 * (`scan-limit` / `scan-timeout`) so unscanned content is reported, never
 * silently treated as clean.
 */
/** Line-level rules outside SCAN_RULES that a suppression comment may name. */
const EXTRA_SUPPRESSIBLE_RULES: readonly string[] = ['high-entropy-string'];

export function scanText(file: string, content: string, options: ScanOptions = {}): Finding[] {
  const maxLineLength = options.maxLineLength ?? 10_000;
  const maxScanMs = options.maxScanMsPerFile ?? 1_000;
  const now = options.now ?? Date.now;
  const deadline = now() + maxScanMs;
  const checkEntropy = (options.entropy ?? true) && !ENTROPY_SKIP_FILES.has(basename(file));
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i]!;
    if (rawLine.length === 0) continue;
    if (now() > deadline) {
      findings.push({
        file,
        line: i + 1,
        rule: 'scan-timeout',
        severity: 'low',
        message: `Per-file scan budget of ${maxScanMs}ms exceeded; remaining lines not scanned`,
        snippet: snippetOf(rawLine),
      });
      break;
    }
    let line = rawLine;
    if (rawLine.length > maxLineLength) {
      line = rawLine.slice(0, maxLineLength);
      findings.push({
        file,
        line: i + 1,
        rule: 'scan-limit',
        severity: 'low',
        message: `Line exceeds ${maxLineLength} chars; only the first ${maxLineLength} were scanned`,
        snippet: snippetOf(rawLine),
      });
    }
    const marker = parseSuppression(rawLine);
    if (marker !== undefined && !marker.valid) {
      findings.push({
        file,
        line: i + 1,
        rule: 'invalid-suppression',
        severity: 'medium',
        message: marker.problem,
        snippet: snippetOf(rawLine),
      });
    }
    const previous = i > 0 ? parseSuppression(lines[i - 1]!) : undefined;
    const active = [
      marker?.valid && marker.scope === 'line' ? marker : undefined,
      previous?.valid && previous.scope === 'next-line' ? previous : undefined,
    ].filter((entry): entry is ValidSuppression => entry !== undefined);
    for (const rule of SCAN_RULES) {
      rule.pattern.lastIndex = 0;
      if (!rule.pattern.test(line)) continue;
      const suppression = active.find((entry) => entry.rule === rule.id);
      if (suppression !== undefined) {
        // Kept as a low (non-blocking) finding so reviewers still see what
        // was waived and why in annotations and the job summary.
        findings.push({
          file,
          line: i + 1,
          rule: 'suppressed',
          severity: 'low',
          message: `${rule.id} (${rule.severity}) suppressed: ${suppression.reason}`,
          snippet: snippetOf(line),
        });
        continue;
      }
      findings.push({
        file,
        line: i + 1,
        rule: rule.id,
        severity: rule.severity,
        message: rule.message,
        snippet: snippetOf(line),
      });
    }
    if (checkEntropy) {
      const token = findHighEntropyToken(line);
      const suppression = active.find((entry) => entry.rule === 'high-entropy-string');
      if (token !== undefined && suppression !== undefined) {
        findings.push({
          file,
          line: i + 1,
          rule: 'suppressed',
          severity: 'low',
          message: `high-entropy-string (medium) suppressed: ${suppression.reason}`,
          snippet: snippetOf(line),
        });
      } else if (token !== undefined) {
        findings.push({
          file,
          line: i + 1,
          rule: 'high-entropy-string',
          severity: 'medium',
          message: `High-entropy string (${token.length} chars) may be a hardcoded credential`,
          snippet: snippetOf(line),
        });
      }
    }
  }
  if (isNpmrc(file)) findings.push(...scanNpmrc(file, content, options.allowedRegistryHosts));
  return findings;
}

/** True when a '/'-normalized repository-relative path matches an ignore entry. */
export function isIgnored(relPath: string, ignores: string[]): boolean {
  const normalized = relPath.split('\\').join('/');
  return ignores.some((entry) => normalized === entry || normalized.startsWith(entry) || normalized.includes(entry));
}

/** Where a symbolic link's target lands relative to the scanned repository. */
export type SymlinkScope = 'internal' | 'external' | 'unresolved';

/** One symbolic link found during a scan. The link is reported, never followed. */
export interface SymlinkReport {
  /** Repository-relative, '/'-normalized path of the link itself. */
  path: string;
  /** Target exactly as stored in the link (relative or absolute). */
  target: string;
  /** Repository-relative path the link resolves to; null when unresolved. */
  resolvedPath: string | null;
  /** `internal` (inside the repository), `external` (escapes it), `unresolved`. */
  scope: SymlinkScope;
  /** True when the resolved target does not exist. */
  broken: boolean;
}

/** Maximum links followed when resolving a chained link before calling it unresolved. */
export const MAX_SYMLINK_CHAIN = 32;

function isWithin(rootAbs: string, candidateAbs: string): boolean {
  const rel = relative(rootAbs, candidateAbs);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

/** True when `candidateAbs` is the repository root or lies inside it. */
export function isInsideRoot(rootAbs: string, candidateAbs: string): boolean {
  return isWithin(rootAbs, candidateAbs);
}

function toRepoPath(relPath: string): string {
  return relPath.split('\\').join('/');
}

/**
 * Classifies the symbolic link at `relPath` without following its target.
 *
 * The raw target is resolved hop by hop against the link's directory (absolute
 * targets are taken as-is). Every hop is checked against the repository root
 * before it is inspected, and the real path of each hop's parent is checked
 * too, so a directory symlink cannot smuggle resolution outside the workspace.
 * Targets outside the root are reported as `external` and never read; missing
 * targets are `broken`; cycles and chains longer than MAX_SYMLINK_CHAIN are
 * `unresolved`. Returns undefined when `relPath` is not a readable symlink or
 * escapes the root.
 */
export function classifySymlink(rootDir: string, relPath: string): SymlinkReport | undefined {
  const rootAbs = resolve(rootDir);
  const linkAbs = resolve(rootAbs, relPath);
  if (!isWithin(rootAbs, linkAbs) || linkAbs === rootAbs) return undefined;
  let target: string;
  try {
    target = readlinkSync(linkAbs);
  } catch {
    return undefined;
  }
  let rootReal: string;
  try {
    rootReal = realpathSync(rootAbs);
  } catch {
    rootReal = rootAbs;
  }
  const base: SymlinkReport = {
    path: toRepoPath(relative(rootAbs, linkAbs)),
    target,
    resolvedPath: null,
    scope: 'internal',
    broken: false,
  };
  const seen = new Set<string>([linkAbs]);
  // A drive-qualified or UNC target on a platform where it is not absolute
  // (e.g. a Windows path scanned on Linux) cannot be resolved against the
  // repository and is never followed.
  if (!isAbsolute(target) && (/^[A-Za-z]:[\\/]/.test(target) || target.startsWith('\\\\'))) {
    return { ...base, scope: 'external' };
  }
  let current = isAbsolute(target) ? resolve(target) : resolve(dirname(linkAbs), target);
  for (let depth = 0; depth < MAX_SYMLINK_CHAIN; depth++) {
    if (!isWithin(rootAbs, current)) return { ...base, scope: 'external' };
    try {
      if (!isWithin(rootReal, realpathSync(dirname(current)))) {
        return { ...base, scope: 'external' };
      }
    } catch {
      // Missing parent: the lstat below reports the link as broken.
    }
    let stat;
    try {
      stat = lstatSync(current);
    } catch {
      return { ...base, broken: true };
    }
    if (!stat.isSymbolicLink()) {
      return { ...base, resolvedPath: toRepoPath(relative(rootAbs, current)) || '.' };
    }
    if (seen.has(current)) return { ...base, scope: 'unresolved' }; // cycle
    seen.add(current);
    let next: string;
    try {
      next = readlinkSync(current);
    } catch {
      return { ...base, scope: 'unresolved' };
    }
    current = isAbsolute(next) ? resolve(next) : resolve(dirname(current), next);
  }
  return { ...base, scope: 'unresolved' };
}

/** Severity of a symlink report: external targets are medium, everything else low. */
export function symlinkSeverity(report: SymlinkReport): Severity {
  return report.scope === 'external' ? 'medium' : 'low';
}

/** Human-readable description of a symlink, used in annotations and summaries. */
export function formatSymlink(report: SymlinkReport): string {
  const where =
    report.scope === 'external'
      ? 'target outside the repository, not followed or scanned'
      : report.scope === 'unresolved'
        ? 'target could not be resolved (cyclic or too deep)'
        : report.broken
          ? 'broken link, target does not exist'
          : 'target inside the repository, not followed or scanned';
  return `${report.path}: symlink -> ${report.target} (${where})`;
}

/** Result of a scan: malware findings plus every symbolic link that was seen. */
export interface ScanResult {
  findings: Finding[];
  symlinks: SymlinkReport[];
}

/**
 * Recursively scans a directory tree for malware indicators and reports every
 * symbolic link. Skips binaries and ignored paths. Symlinks are never
 * followed: they are classified by target and reported instead.
 */
export function scanRepository(rootDir: string, options: ScanOptions = {}): ScanResult {
  const ignores = [...DEFAULT_IGNORE, ...(options.ignore ?? [])];
  const maxBytes = options.maxFileBytes ?? 2 * 1024 * 1024;
  const findings: Finding[] = [];
  const symlinks: SymlinkReport[] = [];

  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      const rel = relative(rootDir, full);
      if (isIgnored(rel, ignores)) continue;
      if (entry.isSymbolicLink()) {
        const report = classifySymlink(rootDir, rel);
        if (report !== undefined) symlinks.push(report);
        continue;
      }
      if (entry.isDirectory()) {
        walk(full);
        continue;
      }
      if (!entry.isFile()) continue;
      const stat = lstatSync(full);
      if (stat.size > maxBytes) continue;
      const content = readFileSync(full, 'utf8');
      if (content.includes('\u0000')) continue; // binary
      findings.push(...scanText(rel.split('\\').join('/'), content, options));
    }
  };

  walk(rootDir);
  return { findings, symlinks };
}

/** Findings-only view of {@link scanRepository}, kept for existing callers. */
export function scanDirectory(rootDir: string, options: ScanOptions = {}): Finding[] {
  return scanRepository(rootDir, options).findings;
}

export interface HistoryScanOptions extends ScanOptions {
  /** Revision range passed to `git log` (e.g. `main..HEAD`). Default: `--all`. */
  range?: string;
  /** Maximum `git log` output to buffer, in bytes. Default 256 MiB. */
  maxBuffer?: number;
}

/**
 * Parses `git log -p --unified=0` output into the lines each commit added,
 * keyed by commit and file with their new-file line numbers.
 */
export function parseGitLogPatch(
  output: string,
): { commit: string; file: string; lines: { line: number; text: string }[] }[] {
  const chunks: { commit: string; file: string; lines: { line: number; text: string }[] }[] = [];
  let commit = '';
  let current: (typeof chunks)[number] | undefined;
  let nextLine = 0;
  for (const raw of output.split('\n')) {
    const commitMatch = /^commit ([0-9a-f]{7,64})\b/.exec(raw);
    if (commitMatch) {
      commit = commitMatch[1]!;
      current = undefined;
      continue;
    }
    if (raw.startsWith('diff --git ')) {
      current = undefined;
      continue;
    }
    if (raw.startsWith('+++ ')) {
      const path = raw.slice(4);
      if (path === '/dev/null') {
        current = undefined;
        continue;
      }
      current = { commit, file: path.replace(/^b\//, ''), lines: [] };
      chunks.push(current);
      continue;
    }
    const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(raw);
    if (hunk) {
      nextLine = Number(hunk[1]);
      continue;
    }
    if (current && raw.startsWith('+')) {
      current.lines.push({ line: nextLine, text: raw.slice(1) });
      nextLine++;
    }
  }
  return chunks;
}

/**
 * Scans every line ever added in git history, so a secret that was committed
 * and later deleted is still reported. Each finding carries the commit that
 * introduced it. Ignored paths and the usual bounds apply.
 */
export function scanGitHistory(repoDir: string, options: HistoryScanOptions = {}): Finding[] {
  const ignores = [...DEFAULT_IGNORE, ...(options.ignore ?? [])];
  const output = execFileSync(
    'git',
    [
      '-C',
      repoDir,
      'log',
      '-p',
      '--no-color',
      '--no-ext-diff',
      '--no-renames',
      '--unified=0',
      '--format=commit %H',
      options.range ?? '--all',
    ],
    { encoding: 'utf8', maxBuffer: options.maxBuffer ?? 256 * 1024 * 1024 },
  );
  const findings: Finding[] = [];
  const seen = new Set<string>();
  // git log is newest-first; walk oldest-first so each leak is reported once,
  // at the commit that introduced it.
  for (const chunk of parseGitLogPatch(output).reverse()) {
    if (isIgnored(chunk.file, ignores)) continue;
    for (const { line, text } of chunk.lines) {
      if (text.includes('\u0000')) continue;
      for (const finding of scanText(chunk.file, text, options)) {
        const key = `${finding.file}\u0000${finding.rule}\u0000${text.trim()}`;
        if (seen.has(key)) continue;
        seen.add(key);
        findings.push({ ...finding, line, commit: chunk.commit });
      }
    }
  }
  return findings;
}

/** Severities from least to most severe. */
export const SEVERITIES: readonly Severity[] = ['low', 'medium', 'high', 'critical'];

/** Findings at or above this severity block a run unless configured otherwise. */
export const DEFAULT_SEVERITY_THRESHOLD: Severity = 'high';

/**
 * Parses the severity threshold input (case-insensitive, surrounding
 * whitespace ignored). Empty means the default (`high`). Anything other than
 * low, medium, high, or critical throws, so a typo never silently loosens the
 * scan.
 */
export function parseSeverityThreshold(value: string | undefined): Severity {
  const normalized = (value ?? '').trim().toLowerCase();
  if (normalized === '') return DEFAULT_SEVERITY_THRESHOLD;
  if (!(SEVERITIES as readonly string[]).includes(normalized)) {
    throw new Error(
      `invalid malware scan severity threshold "${value}" (expected one of ${SEVERITIES.join(', ')})`,
    );
  }
  return normalized as Severity;
}

/** The severities that block at `threshold`, joined for messages: "high/critical". */
export function blockingSeveritiesLabel(threshold: Severity = DEFAULT_SEVERITY_THRESHOLD): string {
  return SEVERITIES.slice(SEVERITIES.indexOf(threshold)).join('/');
}

/**
 * True when the finding's severity is at or above `threshold` (default
 * `high`, i.e. high and critical block; `medium` also blocks medium findings;
 * `critical` blocks only critical ones). Findings below the threshold are
 * warnings only.
 */
export function isBlocking(finding: Finding, threshold: Severity = DEFAULT_SEVERITY_THRESHOLD): boolean {
  return SEVERITIES.indexOf(finding.severity) >= SEVERITIES.indexOf(threshold);
}

export function formatFinding(finding: Finding): string {
  const at = finding.commit ? ` (commit ${finding.commit.slice(0, 12)})` : '';
  return `${finding.file}:${finding.line}${at} [${finding.severity}] ${finding.rule}: ${finding.message}`;
}

/** Escapes a value for safe inclusion in a markdown table cell. */
function escapeTableCell(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

/**
 * Renders findings as a short markdown table for the Action job summary
 * (`core.summary`), so reviewers see them on the run page. Rows are capped;
 * any overflow is reported as a count, never silently dropped.
 */
export function renderFindingsSummaryMarkdown(
  findings: Finding[],
  maxRows = 50,
  threshold: Severity = DEFAULT_SEVERITY_THRESHOLD,
): string {
  const lines: string[] = ['## Malware scan findings', ''];
  if (findings.length === 0) {
    lines.push('No findings.');
    return lines.join('\n');
  }
  const blocking = findings.filter((finding) => isBlocking(finding, threshold)).length;
  lines.push(
    `${findings.length} finding(s), ${blocking} blocking (${blockingSeveritiesLabel(threshold)}).`,
    '',
    '| File | Line | Severity | Rule | Message |',
    '| --- | ---: | --- | --- | --- |',
  );
  for (const finding of findings.slice(0, maxRows)) {
    lines.push(
      `| ${escapeTableCell(finding.file)} | ${finding.line} | ${finding.severity} | ` +
        `${escapeTableCell(finding.rule)} | ${escapeTableCell(finding.message)} |`,
    );
  }
  if (findings.length > maxRows) {
    lines.push('', `…and ${findings.length - maxRows} more finding(s) not shown.`);
  }
  return lines.join('\n');
}

/**
 * Renders the symbolic links seen by a scan as a markdown table for the Action
 * job summary. Returns an empty string when there are none, so callers can
 * append it unconditionally.
 */
export function renderSymlinksSummaryMarkdown(symlinks: SymlinkReport[], maxRows = 50): string {
  if (symlinks.length === 0) return '';
  const external = symlinks.filter((symlink) => symlink.scope === 'external').length;
  const lines: string[] = [
    '## Symbolic links',
    '',
    `${symlinks.length} symbolic link(s), ${external} pointing outside the repository. ` +
      'Links are reported, never followed or scanned.',
    '',
    '| Path | Target | Resolves to | Scope |',
    '| --- | --- | --- | --- |',
  ];
  for (const symlink of symlinks.slice(0, maxRows)) {
    const resolved =
      symlink.resolvedPath ?? (symlink.scope === 'unresolved' ? '(unresolved)' : '(broken)');
    lines.push(
      `| ${escapeTableCell(symlink.path)} | ${escapeTableCell(symlink.target)} | ` +
        `${escapeTableCell(resolved)} | ${symlink.scope}${symlink.broken ? ', broken' : ''} |`,
    );
  }
  if (symlinks.length > maxRows) {
    lines.push('', `…and ${symlinks.length - maxRows} more symbolic link(s) not shown.`);
  }
  return lines.join('\n');
}

/** One symbolic link in the machine-readable JSON report. */
export interface JsonSymlinkReport {
  path: string;
  target: string;
  resolvedPath: string | null;
  scope: SymlinkScope;
  broken: boolean;
}

/** One finding in the machine-readable JSON report. */
export interface JsonReportFinding {
  file: string;
  line: number;
  rule: string;
  severity: Severity;
  message: string;
}

/** Machine-readable scan report, emitted by `scan --format json`. */
export interface JsonReport {
  version: 1;
  total: number;
  blocking: number;
  findings: JsonReportFinding[];
  /** Present only when the scan reported symbolic links. */
  symlinks?: JsonSymlinkReport[];
}

/**
 * Builds the JSON report for tooling. Each finding carries exactly file, line,
 * rule, severity, and message; snippets are left out so leaked secrets are
 * never copied into a report artifact. Findings keep scan order. Symbolic
 * links are added under `symlinks` only when present, so reports without them
 * keep their existing shape.
 */
export function buildJsonReport(findings: Finding[], symlinks: SymlinkReport[] = []): JsonReport {
  const report: JsonReport = {
    version: 1,
    total: findings.length,
    blocking: findings.filter((finding) => isBlocking(finding)).length,
    findings: findings.map(({ file, line, rule, severity, message }) => ({ file, line, rule, severity, message })),
  };
  if (symlinks.length > 0) {
    report.symlinks = symlinks.map(({ path, target, resolvedPath, scope, broken }) => ({
      path,
      target,
      resolvedPath,
      scope,
      broken,
    }));
  }
  return report;
}

/** Serializes the JSON report (pretty-printed, trailing newline). */
export function renderFindingsJson(findings: Finding[], symlinks: SymlinkReport[] = []): string {
  return `${JSON.stringify(buildJsonReport(findings, symlinks), null, 2)}\n`;
}
