/**
 * The user's own verdict on a finding, kept on the user's machine.
 *
 * `hackmyagent verdict` takes one finding from a JSON report and the word the
 * user gives it, `real` or `noise`, and appends one row to
 * ~/.opena2a/hma-finding-verdicts.jsonl (or $OPENA2A_HOME/...), beside
 * config.json. One JSON object per line.
 *
 * A row holds the check id, the severity, a SHA-256 of the file the finding is
 * about, the classifier's class and confidence when the finding carries them,
 * the verdict, the tool version and the time. It holds no content of the file
 * and no path.
 *
 * Nothing here sends anything: this module opens no connection and imports
 * nothing that does. No scan reads the file either, so a verdict changes
 * nothing a scan reports.
 */

import { closeSync, fchmodSync, mkdirSync, openSync, readFileSync, statSync, writeSync } from 'fs';
import { createHash } from 'crypto';
import { homedir } from 'os';
import { dirname, join, resolve } from 'path';

/** The two words a verdict can be. */
export const FINDING_VERDICTS = ['real', 'noise'] as const;
export type FindingVerdict = (typeof FINDING_VERDICTS)[number];

export function isFindingVerdict(word: unknown): word is FindingVerdict {
  return typeof word === 'string' && (FINDING_VERDICTS as readonly string[]).includes(word);
}

/** One row of the verdict file. `modelClass` and `modelConfidence` are absent when the finding carries no class. */
export interface FindingVerdictRow {
  checkId: string;
  severity: string;
  /** SHA-256 of the file the finding is about, in hex; null when it was recorded without one. */
  contentHash: string | null;
  modelClass?: string;
  modelConfidence?: number;
  verdict: FindingVerdict;
  toolVersion: string;
  /** When the verdict was recorded, ISO-8601. */
  time: string;
}

export function getFindingVerdictsPath(): string {
  const home = process.env.OPENA2A_HOME || join(homedir(), '.opena2a');
  return join(home, 'hma-finding-verdicts.jsonl');
}

const SEVERITIES: readonly string[] = ['critical', 'high', 'medium', 'low'];
const MODEL_CLASSES: readonly string[] = ['benign', 'suspicious', 'malicious'];
/** A check id as the tool writes one: upper-case words joined by hyphens. */
const CHECK_ID = /^[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+$/;

/** What a row needs from one finding of a report. `file` is used to take the hash and is never written. */
export interface ReportFinding {
  checkId: string;
  severity: string;
  file?: string;
  line?: number;
  modelClass?: string;
  modelConfidence?: number;
}

function reportFinding(entry: unknown): ReportFinding | null {
  if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) return null;
  const e = entry as Record<string, unknown>;
  if (typeof e.checkId !== 'string' || !CHECK_ID.test(e.checkId)) return null;
  if (typeof e.severity !== 'string' || !SEVERITIES.includes(e.severity)) return null;
  const finding: ReportFinding = { checkId: e.checkId, severity: e.severity };
  if (typeof e.file === 'string' && e.file.length > 0) finding.file = e.file;
  if (typeof e.line === 'number' && Number.isInteger(e.line)) finding.line = e.line;
  // The class and its confidence are taken together or not at all.
  const intent = e.nanomindIntent;
  if (typeof intent === 'object' && intent !== null) {
    const { classification, confidence } = intent as Record<string, unknown>;
    if (
      typeof classification === 'string' && MODEL_CLASSES.includes(classification)
      && typeof confidence === 'number' && confidence >= 0 && confidence <= 1
    ) {
      finding.modelClass = classification;
      finding.modelConfidence = confidence;
    }
  }
  return finding;
}

/**
 * The findings of a JSON report, as `secure --json` writes them under
 * `findings`. Null when the text is not such a report. An entry with no check
 * id or no severity is not a finding a verdict can be recorded on and is left
 * out.
 */
export function reportFindings(reportText: string): ReportFinding[] | null {
  let report: unknown;
  try {
    report = JSON.parse(reportText);
  } catch {
    return null;
  }
  if (typeof report !== 'object' || report === null || Array.isArray(report)) return null;
  const list = (report as Record<string, unknown>).findings;
  if (!Array.isArray(list)) return null;
  const findings: ReportFinding[] = [];
  for (const entry of list) {
    const finding = reportFinding(entry);
    if (finding) findings.push(finding);
  }
  return findings;
}

export interface FindingSelector {
  checkId: string;
  file?: string;
  line?: number;
}

export type FindingSelection =
  | { kind: 'one'; finding: ReportFinding }
  | { kind: 'none' }
  | { kind: 'several'; count: number };

/** Everything of a finding that reaches a row or decides its hash. */
const rowKey = (f: ReportFinding): string =>
  JSON.stringify([f.checkId, f.severity, f.file ?? null, f.modelClass ?? null, f.modelConfidence ?? null]);

/**
 * The one finding the selector names. Several findings that would give the
 * same row (same check, severity, file and class) count as one.
 */
export function selectFinding(findings: readonly ReportFinding[], selector: FindingSelector): FindingSelection {
  const matches = findings.filter((f) =>
    f.checkId === selector.checkId
    && (selector.file === undefined || f.file === selector.file)
    && (selector.line === undefined || f.line === selector.line));
  if (matches.length === 0) return { kind: 'none' };
  const distinct = new Set(matches.map(rowKey));
  if (distinct.size > 1) return { kind: 'several', count: matches.length };
  return { kind: 'one', finding: matches[0] };
}

/**
 * SHA-256, in hex, of the file a finding names, read under `dir` (the
 * directory the report was made from). Null when there is no regular file to
 * read there.
 */
export function hashFindingFile(dir: string, file: string): string | null {
  try {
    const p = resolve(dir, file);
    if (!statSync(p).isFile()) return null;
    return createHash('sha256').update(readFileSync(p)).digest('hex');
  } catch {
    return null;
  }
}

/** The row for one finding. Key order is the order of the file's columns. */
export function buildFindingVerdictRow(
  finding: ReportFinding,
  verdict: FindingVerdict,
  contentHash: string | null,
  toolVersion: string,
  time: Date,
): FindingVerdictRow {
  return {
    checkId: finding.checkId,
    severity: finding.severity,
    contentHash,
    ...(finding.modelClass !== undefined && finding.modelConfidence !== undefined
      ? { modelClass: finding.modelClass, modelConfidence: finding.modelConfidence }
      : {}),
    verdict,
    toolVersion,
    time: time.toISOString(),
  };
}

/**
 * Appends one row to the verdict file, which is readable and writable by its
 * owner only (0600), as config.json is. `mode` applies only when the file is
 * created, so the chmod narrows a file left wider, before the row is written.
 * A directory created here is owner only too.
 */
export function appendFindingVerdict(p: string, row: FindingVerdictRow): void {
  mkdirSync(dirname(p), { recursive: true, mode: 0o700 });
  const fd = openSync(p, 'a', 0o600);
  try {
    try { fchmodSync(fd, 0o600); } catch { /* Windows: no mode bits */ }
    writeSync(fd, JSON.stringify(row) + '\n');
  } finally {
    closeSync(fd);
  }
}
