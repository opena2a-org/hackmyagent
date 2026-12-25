/**
 * Pending-scan queue for `check` command registry publishes (retry on failure).
 * Stored in ~/.opena2a/hma-pending-scans.json (separate from @opena2a/contribute queue).
 *
 * Each entry is the submission the failed publish sent: the scan's mapped
 * findings, its scan time and the version that scanned it. A retry sends
 * those. An entry an earlier version queued with its findings and without a
 * package version or an ecosystem is sent again without those two. An entry
 * from before the queue held findings has a finding count in their place and
 * no scan time or tool version, so it is not sent again: the registry reads an
 * empty findings list as a scan with no findings.
 */

import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'fs';
import { homedir } from 'os';
import { dirname, join } from 'path';
import type { ScanFinding } from '@opena2a/registry-client';

export function getPendingScansPath(): string {
  const home = process.env.OPENA2A_HOME || join(homedir(), '.opena2a');
  return join(home, 'hma-pending-scans.json');
}

/** What was scanned: a package from npm, or a cloned git repository. */
export type ShareEcosystem = 'npm' | 'github';

/** A queued publish: the fields of the submission `check` sent for the scan. */
export interface PendingScan {
  name: string;
  /** The version the scanned tree's package.json states; absent when it states none, and on an entry an earlier version queued. */
  version?: string;
  /** Absent only on an entry an earlier version queued. */
  ecosystem?: ShareEcosystem;
  score: number;
  maxScore: number;
  projectType: string;
  toolVersion: string;
  scanTimestamp: string;
  findings: ScanFinding[];
}

/** The queued entries, or none when the file is missing, unreadable or not a JSON array. */
export function readPendingScans(p: string): unknown[] {
  try {
    const queue: unknown = JSON.parse(readFileSync(p, 'utf-8'));
    return Array.isArray(queue) ? queue : [];
  } catch {
    return [];
  }
}

const isText = (v: unknown): v is string => typeof v === 'string' && v.length > 0;

function scanFinding(f: unknown): ScanFinding | null {
  if (typeof f !== 'object' || f === null) return null;
  const { checkId, name, severity, passed, message, category } = f as Record<string, unknown>;
  if (!isText(checkId) || typeof name !== 'string' || !isText(severity) || typeof passed !== 'boolean' || typeof message !== 'string') return null;
  if (category !== undefined && typeof category !== 'string') return null;
  return { checkId, name, severity, passed, message, ...(category !== undefined ? { category } : {}) };
}

/**
 * The entry as a submission to send again, holding only the submission's
 * fields, or null when any is missing or malformed. The package version and
 * the ecosystem may be missing: an earlier version queued neither. An entry
 * with a finding count and a queue time, and no findings, scan time or tool
 * version, is null.
 */
export function resendablePendingScan(entry: unknown): PendingScan | null {
  if (typeof entry !== 'object' || entry === null) return null;
  const e = entry as Record<string, unknown>;
  if (!isText(e.name) || !isText(e.projectType) || !isText(e.toolVersion)) return null;
  if (typeof e.score !== 'number' || !Number.isFinite(e.score)) return null;
  if (typeof e.maxScore !== 'number' || !Number.isFinite(e.maxScore)) return null;
  if (!isText(e.scanTimestamp) || Number.isNaN(Date.parse(e.scanTimestamp))) return null;
  if (e.version !== undefined && !isText(e.version)) return null;
  if (e.ecosystem !== undefined && e.ecosystem !== 'npm' && e.ecosystem !== 'github') return null;
  if (!Array.isArray(e.findings)) return null;
  const findings: ScanFinding[] = [];
  for (const f of e.findings) {
    const finding = scanFinding(f);
    if (!finding) return null;
    findings.push(finding);
  }
  return {
    name: e.name,
    ...(e.version !== undefined ? { version: e.version } : {}),
    ...(e.ecosystem !== undefined ? { ecosystem: e.ecosystem } : {}),
    score: e.score,
    maxScore: e.maxScore,
    projectType: e.projectType,
    toolVersion: e.toolVersion,
    scanTimestamp: e.scanTimestamp,
    findings,
  };
}

/**
 * Writes the queue readable and writable by its owner only (0600), as
 * writeConfig in opt-in.ts writes config.json. `mode` applies only when the
 * file is created, so the chmod narrows a queue an earlier version left at
 * 0644.
 */
export function writePendingScans(p: string, queue: unknown[]): void {
  mkdirSync(dirname(p), { recursive: true });
  writeFileSync(p, JSON.stringify(queue, null, 2), { mode: 0o600 });
  try { chmodSync(p, 0o600); } catch { /* Windows: no mode bits */ }
}
