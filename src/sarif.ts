import type { Finding, Severity, SymlinkReport } from './scanner.js';
import { SCAN_RULES, formatSymlink, symlinkSeverity } from './scanner.js';

/**
 * SARIF 2.1.0 exporter for scanner findings, so GitHub code scanning
 * (`github/codeql-action/upload-sarif`) can show them as alerts on PRs.
 */

const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';

/** Rules that are not regex rules in SCAN_RULES but can still be emitted. */
const EXTRA_RULES: { id: string; message: string; severity: Severity }[] = [
  { id: 'npmrc-unknown-registry', message: '.npmrc registry override points to an unknown host', severity: 'high' },
  { id: 'high-entropy-string', message: 'High-entropy string may be a hardcoded credential', severity: 'medium' },
  { id: 'scan-limit', message: 'Line exceeded the scan length bound', severity: 'low' },
  { id: 'scan-timeout', message: 'File exceeded the scan time budget', severity: 'low' },
  {
    id: 'symlink',
    message: 'Symbolic link reported; its target is never followed or scanned',
    severity: 'medium',
  },
];

export function sarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'high' || severity === 'critical') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

/** GitHub's security-severity property (0.0–10.0) for each severity. */
const SECURITY_SEVERITY: Record<Severity, string> = {
  critical: '9.5',
  high: '8.0',
  medium: '5.0',
  low: '2.0',
};

export interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: unknown[];
}

export function toSarif(
  findings: Finding[],
  toolVersion = '0.1.0',
  symlinks: SymlinkReport[] = [],
): SarifLog {
  const ruleDefs = [
    ...SCAN_RULES.map((r) => ({ id: r.id, message: r.message, severity: r.severity })),
    ...EXTRA_RULES,
  ];
  const known = new Set(ruleDefs.map((r) => r.id));
  for (const f of findings) {
    if (!known.has(f.rule)) {
      ruleDefs.push({ id: f.rule, message: f.message, severity: f.severity });
      known.add(f.rule);
    }
  }
  const ruleIndex = new Map(ruleDefs.map((r, i) => [r.id, i]));
  const symlinkResults = symlinks.map((symlink) => ({
    ruleId: 'symlink',
    ruleIndex: ruleIndex.get('symlink'),
    level: sarifLevel(symlinkSeverity(symlink)),
    message: { text: formatSymlink(symlink) },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: symlink.path, uriBaseId: '%SRCROOT%' },
          region: { startLine: 1 },
        },
      },
    ],
    partialFingerprints: {
      primaryLocationLineHash: `symlink:${symlink.path}:${symlink.target}`,
    },
  }));

  return {
    $schema: SARIF_SCHEMA,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'splitstream-malware-scan',
            version: toolVersion,
            informationUri: 'https://github.com/SplitStream-Labs/splitstream-actions',
            rules: ruleDefs.map((r) => ({
              id: r.id,
              shortDescription: { text: r.message },
              defaultConfiguration: { level: sarifLevel(r.severity) },
              properties: { 'security-severity': SECURITY_SEVERITY[r.severity], tags: ['security'] },
            })),
          },
        },
        results: [
          ...findings.map((f) => ({
            ruleId: f.rule,
            ruleIndex: ruleIndex.get(f.rule),
            level: sarifLevel(f.severity),
            message: { text: f.commit ? `${f.message} (introduced in commit ${f.commit})` : f.message },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: f.file, uriBaseId: '%SRCROOT%' },
                  region: { startLine: Math.max(1, f.line) },
                },
              },
            ],
            partialFingerprints: {
              primaryLocationLineHash: `${f.rule}:${f.file}:${f.commit ?? ''}:${f.snippet}`,
            },
            ...(f.commit ? { properties: { commit: f.commit } } : {}),
          })),
          ...symlinkResults,
        ],
      },
    ],
  };
}
