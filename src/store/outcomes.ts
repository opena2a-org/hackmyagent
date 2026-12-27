/**
 * What became of each finding between two `secure` scans of one project.
 *
 * A scan knows when it fixed a finding and when the person running it set one
 * aside. It did not know what happened between two scans: whether a finding
 * it showed was then removed by hand. This module keeps that, in two files in
 * the project's user store (`project-store.ts` spells both names), outside
 * the scanned tree:
 *
 *   - the snapshot: the last scan's findings that did not pass, replaced by
 *     every scan;
 *   - the outcomes file: one JSON line per earlier finding per later scan.
 *
 * What a snapshot entry holds, field by field: `checkId`, `file` (as the
 * result gives it, relative to the scanned directory), `line`, `place` (first,
 * second, ... among findings of the same check in the same file, in line
 * order), `suppressed`, and `suppressedBy` when suppressed. Nothing else. No
 * name, message or description, no text of the scanned file, and no hash,
 * length or other measurement of anything matched: the rule the redaction
 * fields follow (`security-check.ts`, "CLASSIFICATION, never a MEASUREMENT OF
 * THE BODY") holds for both files.
 *
 * What an outcome line holds: `checkId`, `file`, `line`, `place`,
 * `earlierScanAt`, `scanAt`, `toolVersion`, `outcome`, `suppressedBy` when the
 * outcome is `suppressed`, and `verdict` when the caller has one for that
 * identity. `file` is one key so that a later reader can drop the location
 * whole; a count per check reads `checkId`, `outcome`, `suppressedBy`,
 * `toolVersion` and `verdict`, and none of the rest.
 *
 * Identity is (`checkId`, `file`, `place`). `line` is kept for a person
 * reading the file and decides nothing: an edit above a finding moves its
 * line and leaves its place.
 *
 * Nothing here sends anything, and no module that sends anything imports
 * this one. Nothing here changes a finding, a score or an exit code: the
 * functions read identity fields and return counts.
 */

import * as fs from 'fs';
import * as path from 'path';

export const OUTCOME_KINDS = ['gone', 'fixed_by_tool', 'suppressed', 'still_there', 'file_gone'] as const;
export type OutcomeKind = (typeof OUTCOME_KINDS)[number];

/** The identity fields of one finding, as a scan reports them. */
export interface FindingLocation {
  checkId: string;
  file: string;
  line?: number;
  /** The channel that set it aside; absent on a listed finding. */
  suppressedBy?: string;
  /** This run's `--fix` fixed it and the re-scan did not disprove the fix. */
  fixedByTool?: boolean;
}

export interface SnapshotEntry {
  checkId: string;
  file: string;
  line?: number;
  place: number;
  suppressed: boolean;
  suppressedBy?: string;
}

/**
 * Which checks a scan ran. Two scans are compared only when these agree: a
 * quick scan runs a fraction of the checks, and a finding it did not look for
 * is not a finding that went away.
 */
export interface ScanMode {
  scanDepth: string;
  staticOnly: boolean;
  deep: boolean;
  includeDist: boolean;
  /** The detected project type decides which checks apply to the tree. */
  projectType: string;
}

export interface FindingsSnapshot {
  schemaVersion: 1;
  scanAt: string;
  toolVersion: string;
  mode: ScanMode;
  findings: SnapshotEntry[];
}

export interface OutcomeLine {
  checkId: string;
  file: string;
  line?: number;
  place: number;
  earlierScanAt: string;
  scanAt: string;
  toolVersion: string;
  outcome: OutcomeKind;
  suppressedBy?: string;
  verdict?: string;
}

/** The six counts, and the time of the scan they are measured against. */
export interface OutcomesSummary {
  earlierScanAt: string;
  gone: number;
  fixed_by_tool: number;
  suppressed: number;
  still_there: number;
  file_gone: number;
  new: number;
}

/** `--no-outcomes` (Commander sets `outcomes: false`) or `HMA_OUTCOMES=off`. */
export function outcomesTurnedOff(flag: boolean | undefined, env: NodeJS.ProcessEnv = process.env): boolean {
  if (flag === false) return true;
  const v = (env.HMA_OUTCOMES ?? '').trim().toLowerCase();
  return v === 'off' || v === '0' || v === 'false' || v === 'no';
}

const identityKey = (e: { checkId: string; file: string; place: number }): string =>
  `${e.checkId}\0${e.file}\0${e.place}`;

/**
 * Give each location its place among the same check in the same file: line
 * order, a finding without a line after those with one, input order between
 * equals. Listed and set-aside findings are placed together, so setting one
 * aside does not renumber its neighbours.
 */
export function placeFindings<T extends FindingLocation>(locations: readonly T[]): Array<{ at: T; place: number }> {
  const groups = new Map<string, T[]>();
  for (const loc of locations) {
    const key = `${loc.checkId}\0${loc.file}`;
    const group = groups.get(key);
    if (group) group.push(loc);
    else groups.set(key, [loc]);
  }
  const out: Array<{ at: T; place: number }> = [];
  for (const group of groups.values()) {
    const ordered = group
      .map((at, index) => ({ at, index }))
      .sort((a, b) => {
        const la = typeof a.at.line === 'number' ? a.at.line : Number.POSITIVE_INFINITY;
        const lb = typeof b.at.line === 'number' ? b.at.line : Number.POSITIVE_INFINITY;
        return la === lb ? a.index - b.index : la - lb;
      });
    ordered.forEach((o, i) => out.push({ at: o.at, place: i + 1 }));
  }
  return out;
}

/**
 * The snapshot of one scan. A finding this run's `--fix` fixed is left out:
 * it is no longer in the tree, and keeping it would make the next scan record
 * the tool's own fix as something the person did.
 */
export function buildSnapshot(
  locations: readonly FindingLocation[],
  meta: { scanAt: string; toolVersion: string; mode: ScanMode },
): FindingsSnapshot {
  const findings = placeFindings(locations.filter((l) => !l.fixedByTool))
    .map(({ at, place }): SnapshotEntry => ({
      checkId: at.checkId,
      file: at.file,
      ...(typeof at.line === 'number' ? { line: at.line } : {}),
      place,
      suppressed: at.suppressedBy !== undefined,
      ...(at.suppressedBy !== undefined ? { suppressedBy: at.suppressedBy } : {}),
    }))
    .sort((a, b) => (a.checkId < b.checkId ? -1 : a.checkId > b.checkId ? 1
      : a.file < b.file ? -1 : a.file > b.file ? 1 : a.place - b.place));
  return { schemaVersion: 1, scanAt: meta.scanAt, toolVersion: meta.toolVersion, mode: meta.mode, findings };
}

export function sameMode(a: ScanMode, b: ScanMode): boolean {
  return a.scanDepth === b.scanDepth && a.staticOnly === b.staticOnly && a.deep === b.deep
    && a.includeDist === b.includeDist && a.projectType === b.projectType;
}

/**
 * Compare an earlier snapshot with this scan's findings. One line per earlier
 * finding; a finding of this scan with no earlier match is counted as `new`
 * and gets no line.
 *
 * `fileExists` answers for a `file` of the earlier snapshot. A finding whose
 * file is no longer there is `file_gone`, never `gone`: deleting a file is
 * not the same act as repairing it, and is counted apart.
 */
export function compareWithEarlier(
  earlier: FindingsSnapshot,
  current: readonly FindingLocation[],
  opts: {
    scanAt: string;
    toolVersion: string;
    fileExists: (file: string) => boolean;
    /** The person's own verdict on that identity, when a local file of them exists. */
    verdictFor?: (identity: { checkId: string; file: string; place: number }) => string | undefined;
  },
): { lines: OutcomeLine[]; summary: OutcomesSummary } {
  const now = new Map<string, FindingLocation>();
  for (const { at, place } of placeFindings(current)) {
    now.set(identityKey({ checkId: at.checkId, file: at.file, place }), at);
  }
  const summary: OutcomesSummary = {
    earlierScanAt: earlier.scanAt,
    gone: 0,
    fixed_by_tool: 0,
    suppressed: 0,
    still_there: 0,
    file_gone: 0,
    new: 0,
  };
  const lines: OutcomeLine[] = [];
  const matched = new Set<string>();
  const existence = new Map<string, boolean>();
  for (const e of earlier.findings) {
    const key = identityKey(e);
    const match = now.get(key);
    let outcome: OutcomeKind;
    let suppressedBy: string | undefined;
    if (match) {
      matched.add(key);
      if (match.fixedByTool) outcome = 'fixed_by_tool';
      else if (match.suppressedBy !== undefined) { outcome = 'suppressed'; suppressedBy = match.suppressedBy; }
      else outcome = 'still_there';
    } else {
      let exists = existence.get(e.file);
      if (exists === undefined) {
        exists = opts.fileExists(e.file);
        existence.set(e.file, exists);
      }
      outcome = exists ? 'gone' : 'file_gone';
    }
    summary[outcome] += 1;
    const verdict = opts.verdictFor?.({ checkId: e.checkId, file: e.file, place: e.place });
    lines.push({
      checkId: e.checkId,
      file: e.file,
      ...(typeof e.line === 'number' ? { line: e.line } : {}),
      place: e.place,
      earlierScanAt: earlier.scanAt,
      scanAt: opts.scanAt,
      toolVersion: opts.toolVersion,
      outcome,
      ...(suppressedBy !== undefined ? { suppressedBy } : {}),
      ...(typeof verdict === 'string' && verdict.length > 0 ? { verdict } : {}),
    });
  }
  for (const key of now.keys()) {
    if (!matched.has(key)) summary.new += 1;
  }
  return { lines, summary };
}

/**
 * The earlier snapshot, or undefined when there is none or the file is not
 * one this version wrote. Only identity fields are taken from it, each
 * checked for its type, so a damaged file yields fewer entries, never a field
 * this module does not keep.
 */
export function readSnapshot(snapshotPath: string): FindingsSnapshot | undefined {
  let parsed: any;
  try {
    parsed = JSON.parse(fs.readFileSync(snapshotPath, 'utf-8'));
  } catch {
    return undefined;
  }
  if (!parsed || typeof parsed !== 'object' || parsed.schemaVersion !== 1) return undefined;
  if (typeof parsed.scanAt !== 'string' || typeof parsed.toolVersion !== 'string' || !Array.isArray(parsed.findings)) return undefined;
  const m = parsed.mode;
  if (!m || typeof m !== 'object' || typeof m.scanDepth !== 'string' || typeof m.projectType !== 'string') return undefined;
  const findings: SnapshotEntry[] = [];
  for (const f of parsed.findings) {
    if (!f || typeof f.checkId !== 'string' || typeof f.file !== 'string') continue;
    if (!Number.isInteger(f.place) || f.place < 1) continue;
    findings.push({
      checkId: f.checkId,
      file: f.file,
      ...(Number.isInteger(f.line) ? { line: f.line } : {}),
      place: f.place,
      suppressed: f.suppressed === true,
      ...(f.suppressed === true && typeof f.suppressedBy === 'string' ? { suppressedBy: f.suppressedBy } : {}),
    });
  }
  return {
    schemaVersion: 1,
    scanAt: parsed.scanAt,
    toolVersion: parsed.toolVersion,
    mode: {
      scanDepth: m.scanDepth,
      staticOnly: m.staticOnly === true,
      deep: m.deep === true,
      includeDist: m.includeDist === true,
      projectType: m.projectType,
    },
    findings,
  };
}

/**
 * Write the snapshot under a temporary name in the same directory and rename
 * it into place, so a reader (or a second scan running at the same moment)
 * sees the earlier file or the new one, never part of one.
 */
export function writeSnapshot(snapshotPath: string, snapshot: FindingsSnapshot): void {
  const tmp = `${snapshotPath}.${process.pid}.${Date.now()}.tmp`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(snapshot, null, 2) + '\n', { encoding: 'utf-8', flag: 'wx', mode: 0o600 });
    fs.renameSync(tmp, snapshotPath);
  } catch (e) {
    try { fs.unlinkSync(tmp); } catch { /* never created, or already renamed */ }
    throw e;
  }
}

export function appendOutcomes(outcomesPath: string, lines: readonly OutcomeLine[]): void {
  if (lines.length === 0) return;
  // One write, opened for append: lines of two scans do not interleave.
  fs.appendFileSync(outcomesPath, lines.map((l) => JSON.stringify(l)).join('\n') + '\n', { encoding: 'utf-8', mode: 0o600 });
}

/** Just the two paths and the directory step, so this module spells no file name. */
export interface OutcomesStore {
  findingsSnapshotPath: string;
  outcomesPath: string;
  ensure(): unknown;
}

/**
 * The whole step for one scan: compare with the earlier snapshot when there is
 * one from a scan that ran the same checks, append the outcome lines, then
 * replace the snapshot. Returns the counts when a comparison was made.
 *
 * `scannedDir` is read only to ask whether a file of the earlier snapshot is
 * still there (`lstat`, no content). It is never written to.
 */
export function recordOutcomes(args: {
  store: OutcomesStore;
  scannedDir: string;
  current: readonly FindingLocation[];
  scanAt: string;
  toolVersion: string;
  mode: ScanMode;
  verdictFor?: (identity: { checkId: string; file: string; place: number }) => string | undefined;
}): OutcomesSummary | undefined {
  const { store, scannedDir, current, scanAt, toolVersion, mode } = args;
  const earlier = readSnapshot(store.findingsSnapshotPath);
  let summary: OutcomesSummary | undefined;
  store.ensure();
  if (earlier && sameMode(earlier.mode, mode)) {
    const compared = compareWithEarlier(earlier, current, {
      scanAt,
      toolVersion,
      fileExists: (file) => {
        try {
          fs.lstatSync(path.resolve(scannedDir, file));
          return true;
        } catch (e: any) {
          // Only "not there" means gone. A file that cannot be examined is
          // treated as present, so its finding is never recorded as a deletion.
          return !(e?.code === 'ENOENT' || e?.code === 'ENOTDIR');
        }
      },
      verdictFor: args.verdictFor,
    });
    appendOutcomes(store.outcomesPath, compared.lines);
    summary = compared.summary;
  }
  writeSnapshot(store.findingsSnapshotPath, buildSnapshot(current, { scanAt, toolVersion, mode }));
  return summary;
}

/** The one text line, printed only when an earlier snapshot was compared. */
export function outcomesTextLine(s: OutcomesSummary): string {
  return `Since the scan of ${s.earlierScanAt}: ${s.gone} gone, ${s.fixed_by_tool} fixed by the tool, `
    + `${s.suppressed} suppressed, ${s.still_there} still there, ${s.file_gone} in a file that is gone, ${s.new} new`;
}
