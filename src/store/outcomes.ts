/**
 * What became of each finding between two `secure` scans of one project.
 *
 * A scan knows when it fixed a finding and when the person running it set one
 * aside. It did not know what happened between two scans: whether a finding
 * it showed was then removed by hand. This module keeps that, in two files in
 * the project's user store (`project-store.ts` spells both names), outside
 * the scanned tree:
 *
 *   - the snapshot: the last scan's findings that did not pass, and how far
 *     each layer of that scan ran, replaced by every scan that ran no layer
 *     in part;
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
 * `gone` is what a person's repair looks like, so it is said last. A scan can
 * stop reporting a finding at its earlier place with nothing repaired there,
 * and each such way has its own answer (`compareWithEarlier`):
 *
 *   - the scans were made by two versions of the tool, whose checks may
 *     differ: not compared;
 *   - a path entry of the person running the scan now covers the file. A
 *     finding that names several files then names another one, and no
 *     finding is listed at the covered file: `suppressed`, with the channel;
 *   - a finding that names several files is listed under another of them
 *     (a path entry was removed, or another file joined it), and still
 *     names the earlier file: what became of that finding;
 *   - this run's `--fix` wrote for the check and the re-scan re-pointed the
 *     finding at a file still open: `fixed_by_tool`.
 *
 * Nothing here sends anything, and no module that sends anything imports
 * this one. Nothing here changes a finding, a score or an exit code: the
 * functions read identity fields and return counts.
 */

import * as fs from 'fs';
import * as path from 'path';
import { deepScanIncomplete, deepScanNotRunLines, unreadInputCount } from '../hardening/settled-outcome';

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
  /**
   * This run's `--fix` wrote for it and the re-scan found the check still
   * reporting. The scan then names a file still open, which may not be the
   * file it named before. Read by the comparison, written to neither file.
   */
  fixUnconfirmed?: boolean;
  /**
   * Every file the finding names, `file` among them, when it names more than
   * one. Read by the comparison, written to neither file.
   */
  covers?: readonly string[];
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
 * How far one layer of a scan ran, read off the scan after it ended:
 *   `full`  it ran over everything it had to read;
 *   `part`  it ran and left something unread (an input it could not read, a
 *           cap, a file it got no answer for);
 *   `none`  it was asked for and did not run (no key, a failed call, a model
 *           that is not there);
 *   `off`   it was not asked for.
 */
export const LAYER_RUNS = ['full', 'part', 'none', 'off'] as const;
export type LayerRun = (typeof LAYER_RUNS)[number];

/** The layers that report findings. */
export const LAYERS = ['static', 'structural', 'semantic', 'deep'] as const;
export type LayersRun = Record<(typeof LAYERS)[number], LayerRun>;

/**
 * Which checks a scan ran. Two scans are compared only when these agree: a
 * finding the later scan did not look for is not a finding that went away.
 *
 * The first five say what was asked for. The last three say what ran, and are
 * measured: asking for `--deep` and running it are two facts, and only the
 * second lets a missing finding be called `gone`. `scanModeOf` is the one
 * place they are derived.
 */
export interface ScanMode {
  scanDepth: string;
  staticOnly: boolean;
  deep: boolean;
  includeDist: boolean;
  /** The detected project type decides which checks apply to the tree. */
  projectType: string;
  /** How far each layer ran. */
  layers: LayersRun;
  /** The static checks the scan left out, by method name, sorted. */
  checksLeftOut: string[];
  /** What the semantic pass said of its own files: it decides which analysis runs. */
  semanticIntegrity: string;
}

/** The parts of a scan result that say what ran. No finding text is read. */
export interface ScanRunRecord {
  findings?: unknown[];
  suppressed?: Parameters<typeof deepScanIncomplete>[0]['suppressed'];
  projectType?: unknown;
  coverage?: {
    executions?: ReadonlyArray<{ method: string; completed: boolean; skipReason?: string; error?: string }>;
    truncations?: readonly unknown[];
    unreadableInputs?: { count: number };
    decode?: { haltedAtBound?: boolean } | null;
  };
}

/**
 * The mode of one scan, from what was asked and from the scan's own record of
 * what ran. A layer is `full` only when the scan says so: a result with no
 * coverage record is `part`, never `full`.
 *
 *   static      `part` when an input was found and not read, a check did not
 *               complete and was not left out on purpose, a pass threw and
 *               the scan went on without it, a cap stopped a walk short, or
 *               the decode pass stopped at its bound;
 *   structural  `off` at quick depth, `none` when the pass threw;
 *   semantic    `off` with --static-only, `none` when the pass did not run,
 *               `part` when its file set was capped or it skipped a file
 *               whose analysis threw;
 *   deep        `off` when not asked for, `none` when it could not run at
 *               all, `part` when a file got no answer. Read where the exit
 *               code reads it, so `--ignore` of the record changes nothing.
 */
export function scanModeOf(scan: {
  asked: { scanDepth: string; staticOnly: boolean; deep: boolean; includeDist: boolean };
  result: ScanRunRecord;
  semantic: { nanomindUsed: boolean; compileSetTruncated: boolean; integrityStatus: string; artifactsFailed?: number };
  /** The passes the scan says threw and were carried on from (`scanner.lastPassesFailed`). */
  passesFailed: readonly string[];
}): ScanMode {
  const { asked, result, semantic } = scan;
  const coverage = result.coverage;
  const executions = coverage?.executions;
  const structuralFailed = scan.passesFailed.includes('structural');
  const staticRanInFull = coverage !== undefined
    && scan.passesFailed.every((p) => p === 'structural')
    && Array.isArray(executions)
    && executions.every((e) => e.error === undefined && (e.completed === true || typeof e.skipReason === 'string'))
    && unreadInputCount(result) === 0
    && (coverage.truncations?.length ?? 0) === 0
    && coverage.decode?.haltedAtBound !== true;
  const layers: LayersRun = {
    static: staticRanInFull ? 'full' : 'part',
    structural: asked.scanDepth === 'quick' ? 'off' : structuralFailed ? 'none' : 'full',
    semantic: asked.staticOnly ? 'off'
      : !semantic.nanomindUsed || semantic.integrityStatus === 'UNAVAILABLE' || semantic.integrityStatus === 'QUARANTINE' ? 'none'
        : semantic.compileSetTruncated || (semantic.artifactsFailed ?? 0) > 0 ? 'part' : 'full',
    deep: !asked.deep ? 'off'
      : deepScanNotRunLines(result).length > 0 ? 'none'
        : deepScanIncomplete(result) ? 'part' : 'full',
  };
  return {
    scanDepth: asked.scanDepth,
    staticOnly: asked.staticOnly,
    deep: asked.deep,
    includeDist: asked.includeDist,
    projectType: String(result.projectType ?? ''),
    layers,
    checksLeftOut: (executions ?? []).filter((e) => typeof e.skipReason === 'string').map((e) => e.method).sort(),
    semanticIntegrity: semantic.integrityStatus,
  };
}

/** True when no layer of the scan ran in part: each ran over all it had to read, did not run, or was not asked for. */
export function noLayerInPart(mode: ScanMode): boolean {
  const layers = mode?.layers;
  return !!layers && LAYERS.every((l) => layers[l] === 'full' || layers[l] === 'none' || layers[l] === 'off');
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
    && a.includeDist === b.includeDist && a.projectType === b.projectType
    && !!a.layers && !!b.layers && LAYERS.every((l) => a.layers[l] === b.layers[l])
    && Array.isArray(a.checksLeftOut) && Array.isArray(b.checksLeftOut)
    && a.checksLeftOut.length === b.checksLeftOut.length
    && a.checksLeftOut.every((m, i) => m === b.checksLeftOut[i])
    && a.semanticIntegrity === b.semanticIntegrity;
}

/**
 * True when a finding of `earlier` that `later` does not report can be said
 * to have gone: the same layers ran in both scans, each over all it had to
 * read. A layer that ran in neither (`none` twice) reported nothing in
 * either, so it is no obstacle; a layer that ran in one only is.
 */
export function comparable(earlier: ScanMode, later: ScanMode): boolean {
  return noLayerInPart(earlier) && noLayerInPart(later) && sameMode(earlier, later);
}

/**
 * Compare an earlier snapshot with this scan's findings. One line per earlier
 * finding; a finding of this scan with no earlier match is counted as `new`
 * and gets no line.
 *
 * `mode` is this scan's. When the two scans are not `comparable`, or were
 * made by two versions of the tool, there are no lines and no summary: this
 * is the one place an outcome is decided, so no caller can write `gone` for a
 * finding the later scan did not look for.
 *
 * `fileExists` answers for a `file` of the earlier snapshot (`stillInTree`
 * in a scan). A finding whose file is no longer there is `file_gone`, never
 * `gone`: deleting a file is not the same act as repairing it, and is counted
 * apart.
 *
 * An earlier finding with no finding at its identity in this scan, in a file
 * that is still there, is `gone` only after three questions, in this order:
 *
 *   1. `pathSetAsideBy`: does a path entry of the person running the scan
 *      cover the file now? Then it is `suppressed`, with that channel. A
 *      finding at a covered file is set aside, and one that names several
 *      files is re-pointed onto another of them, so its absence at the
 *      earlier place says nothing of a repair. This holds whether or not
 *      the cause is still in the file.
 *   2. Does a finding of the same check in this scan name the file among
 *      several (`covers`), listed under another of them? Then the earlier
 *      finding is what that one is: `still_there`, `suppressed` or
 *      `fixed_by_tool`. That finding is then not counted as `new`.
 *   3. Did this run's `--fix` write for the check, and the re-scan find the
 *      check still reporting (`fixUnconfirmed`)? The finding was re-pointed
 *      at what is still open, so the earlier place was changed by the tool:
 *      `fixed_by_tool`, never a person's `gone`.
 */
export function compareWithEarlier(
  earlier: FindingsSnapshot,
  current: readonly FindingLocation[],
  opts: {
    scanAt: string;
    toolVersion: string;
    mode: ScanMode;
    fileExists: (file: string) => boolean;
    /**
     * The channel by which a path entry of the person running the scan sets
     * that file aside for that check now, if one does (`pathSetAsideBy` of
     * the scanner in a scan).
     */
    pathSetAsideBy?: (at: { checkId: string; file: string }) => string | undefined;
    /** The person's own verdict on that identity, when a local file of them exists. */
    verdictFor?: (identity: { checkId: string; file: string; place: number }) => string | undefined;
  },
): { lines: OutcomeLine[]; summary?: OutcomesSummary } {
  if (earlier.toolVersion !== opts.toolVersion || !comparable(earlier.mode, opts.mode)) return { lines: [] };
  const now = new Map<string, FindingLocation>();
  // By check: the findings that name several files, and whether this run's
  // `--fix` wrote for the check without the re-scan confirming it.
  const namingSeveral = new Map<string, Array<{ key: string; at: FindingLocation }>>();
  const fixUnconfirmed = new Set<string>();
  for (const { at, place } of placeFindings(current)) {
    const key = identityKey({ checkId: at.checkId, file: at.file, place });
    now.set(key, at);
    if (at.fixUnconfirmed) fixUnconfirmed.add(at.checkId);
    if (at.covers && at.covers.length > 1) {
      const group = namingSeveral.get(at.checkId);
      if (group) group.push({ key, at });
      else namingSeveral.set(at.checkId, [{ key, at }]);
    }
  }
  // A listed finding before one set aside, and either before a fixed one.
  const rank = (at: FindingLocation): number => (at.fixedByTool ? 2 : at.suppressedBy !== undefined ? 1 : 0);
  const outcomeOf = (at: FindingLocation): { outcome: OutcomeKind; suppressedBy?: string } =>
    at.fixedByTool ? { outcome: 'fixed_by_tool' }
      : at.suppressedBy !== undefined ? { outcome: 'suppressed', suppressedBy: at.suppressedBy }
        : { outcome: 'still_there' };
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
      ({ outcome, suppressedBy } = outcomeOf(match));
    } else {
      let exists = existence.get(e.file);
      if (exists === undefined) {
        exists = opts.fileExists(e.file);
        existence.set(e.file, exists);
      }
      const channel = exists ? opts.pathSetAsideBy?.({ checkId: e.checkId, file: e.file }) : undefined;
      const naming = !exists || channel !== undefined ? undefined
        : (namingSeveral.get(e.checkId) ?? [])
          .filter((n) => n.at.file !== e.file && n.at.covers!.includes(e.file))
          .sort((a, b) => rank(a.at) - rank(b.at))[0];
      if (!exists) {
        outcome = 'file_gone';
      } else if (typeof channel === 'string' && channel.length > 0) {
        outcome = 'suppressed';
        suppressedBy = channel;
      } else if (naming) {
        matched.add(naming.key);
        ({ outcome, suppressedBy } = outcomeOf(naming.at));
      } else if (fixUnconfirmed.has(e.checkId)) {
        outcome = 'fixed_by_tool';
      } else {
        outcome = 'gone';
      }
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
  // A snapshot that does not say how far each layer ran cannot be compared.
  const ml = m.layers;
  if (!ml || typeof ml !== 'object' || !LAYERS.every((l) => (LAYER_RUNS as readonly unknown[]).includes(ml[l]))) return undefined;
  if (!Array.isArray(m.checksLeftOut) || !m.checksLeftOut.every((c: unknown) => typeof c === 'string')) return undefined;
  if (typeof m.semanticIntegrity !== 'string') return undefined;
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
      layers: { static: ml.static, structural: ml.structural, semantic: ml.semantic, deep: ml.deep },
      checksLeftOut: [...m.checksLeftOut],
      semanticIntegrity: m.semanticIntegrity,
    },
    findings,
  };
}

/**
 * Write the snapshot under a temporary name in the same directory and rename
 * it into place, so a reader (or a second scan running at the same moment)
 * sees the earlier file or the new one, never part of one.
 *
 * A snapshot of a scan that ran a layer in part is not written, and the
 * return says so: the next scan would read its missing findings as fixed.
 */
export function writeSnapshot(snapshotPath: string, snapshot: FindingsSnapshot): boolean {
  if (!noLayerInPart(snapshot.mode)) return false;
  const tmp = `${snapshotPath}.${process.pid}.${Date.now()}.tmp`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(snapshot, null, 2) + '\n', { encoding: 'utf-8', flag: 'wx', mode: 0o600 });
    fs.renameSync(tmp, snapshotPath);
    return true;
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

/**
 * Whether `file` of an earlier snapshot is still a file or a directory of the
 * scanned tree. Asked without reading any content (`lstat`, and for a link
 * `realpath` and `stat`).
 *
 * A link that leads out of the tree or nowhere, and a path that is now a
 * pipe, socket or device, answer no: the scan did not read through them, so
 * a finding that was reported there is counted with the deleted files, not
 * as a repair. A link to a file or directory inside the tree answers yes.
 */
export function stillInTree(scannedDir: string, file: string): boolean {
  const at = path.resolve(scannedDir, file);
  let st: fs.Stats;
  try {
    st = fs.lstatSync(at);
  } catch (e: any) {
    // Only "not there" means gone. A path that cannot be examined is treated
    // as present here; a scan that could not read it is one that ran its
    // static layer in part, and that scan records nothing at all.
    return !(e?.code === 'ENOENT' || e?.code === 'ENOTDIR');
  }
  if (st.isFile() || st.isDirectory()) return true;
  if (!st.isSymbolicLink()) return false;
  try {
    const root = fs.realpathSync.native(scannedDir);
    const real = fs.realpathSync.native(at);
    if (real !== root && !real.startsWith(root + path.sep)) return false;
    const target = fs.statSync(real);
    return target.isFile() || target.isDirectory();
  } catch {
    return false;
  }
}

/** Just the two paths and the directory step, so this module spells no file name. */
export interface OutcomesStore {
  findingsSnapshotPath: string;
  outcomesPath: string;
  ensure(): unknown;
}

/**
 * The whole step for one scan: compare with the earlier snapshot when there is
 * one from a scan by this version of the tool in which the same layers ran,
 * append the outcome lines, then replace the snapshot. Returns the counts when a comparison was made.
 *
 * A scan that ran a layer in part reads and writes nothing: the earlier
 * snapshot stays for the next scan that runs in full.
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
  pathSetAsideBy?: (at: { checkId: string; file: string }) => string | undefined;
  verdictFor?: (identity: { checkId: string; file: string; place: number }) => string | undefined;
}): OutcomesSummary | undefined {
  const { store, scannedDir, current, scanAt, toolVersion, mode } = args;
  if (!noLayerInPart(mode)) return undefined;
  const earlier = readSnapshot(store.findingsSnapshotPath);
  let summary: OutcomesSummary | undefined;
  store.ensure();
  if (earlier && earlier.toolVersion === toolVersion && comparable(earlier.mode, mode)) {
    const compared = compareWithEarlier(earlier, current, {
      scanAt,
      toolVersion,
      mode,
      fileExists: (file) => stillInTree(scannedDir, file),
      pathSetAsideBy: args.pathSetAsideBy,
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
