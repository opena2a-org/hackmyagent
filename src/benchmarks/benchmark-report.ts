/**
 * OASB-1 benchmark evaluation over a scan's findings (#458 step 5).
 *
 * Extracted from `src/cli.ts` so the MCP server can share it: importing
 * `cli.ts` is side-effectful (its top-level `program.parseAsync` runs the
 * CLI), so the one honest way to have ONE assessor — the 0.33.0 hold
 * condition — is for both callers to import this module. Behavior is the
 * step-3 contract: NA-first, measured outranks an NA sibling, an all-NA
 * control is `not-applicable` and leaves every denominator, and a control
 * with no record at all is `unverified` — never credited.
 */
import {
  OASB_1_CATEGORIES,
  OASB_1_VERSION,
  OASB_1_NAME,
  getControlsForLevel,
  getControlsForCategory,
  calculateRating,
  type BenchmarkLevel,
  type BenchmarkControl,
  type BenchmarkCategory,
  type BenchmarkResult,
  type BenchmarkCategoryResult,
  type BenchmarkFailingRecord,
  type BenchmarkControlSuppression,
} from './index';
import type { SecurityFinding, ScanResult } from '../hardening/security-check';
import { escapeForDisplay, escapePathForDisplay } from '../ui/display-safe';

export interface LocalControlResult {
  control: BenchmarkControl;
  status: 'passed' | 'failed' | 'unverified' | 'not-applicable';
  findings: string[];
  /** The failing records behind `findings`, parallel to it (#673). */
  failingRecords: BenchmarkFailingRecord[];
  remediation?: string;
  /** Absent subject artifacts, when status is `not-applicable` (#458). */
  naSubjects?: string[];
  /** What the run's own suppression set aside from this control. */
  suppression?: BenchmarkControlSuppression;
}

type WithheldRow = NonNullable<ScanResult['suppressed']>[number];

type FrameworkMappings = NonNullable<BenchmarkControl['frameworkMappings']>;

/** The mappings with each framework's list copied, in the catalogue's key order. */
function copyFrameworkMappings(mappings: FrameworkMappings): FrameworkMappings {
  const copy: FrameworkMappings = {};
  for (const key of Object.keys(mappings) as Array<keyof FrameworkMappings>) {
    const list = mappings[key];
    if (list) copy[key] = [...list];
  }
  return copy;
}

/**
 * What the person running the scan set aside before the assessor read the
 * findings. `rows` are the scan result's `suppressed` and `outOfScope` rows
 * (`--ignore`, `.hmaignore` check rules, `.hmaignore` path rules); `ignored`
 * is the `--ignore` list as given, which also covers a check whose records
 * were removed without a row (a clean record, or a failing one outside the
 * reported list).
 *
 * A control that maps to a withheld check is never credited: unless another
 * of its checks failed it, it is `unverified`, outside every denominator, and
 * marked `suppressed`, so the compliance figure, the rating and the category
 * line cannot move on a suppression the report does not name.
 */
export interface BenchmarkWithheld {
  rows?: ReadonlyArray<WithheldRow>;
  ignored?: ReadonlyArray<string>;
}

/** The suppression record for one control, or `undefined` when nothing it maps to was withheld. */
function controlSuppression(
  control: BenchmarkControl,
  rowsByCheck: ReadonlyMap<string, WithheldRow[]>,
  ignored: ReadonlySet<string>,
): BenchmarkControlSuppression | undefined {
  const checkIds: string[] = [];
  const channels = new Set<string>();
  let withheldFindings = 0;
  for (const id of control.checkIds) {
    const key = id.toUpperCase();
    const rows = rowsByCheck.get(key) ?? [];
    const byFlag = ignored.has(key);
    if (rows.length === 0 && !byFlag) continue;
    checkIds.push(id);
    if (byFlag) channels.add('ignore-flag');
    for (const row of rows) {
      channels.add(row.suppressedBy);
      withheldFindings += row.count;
    }
  }
  if (checkIds.length === 0) return undefined;
  return { checkIds, suppressedBy: [...channels].sort(), findings: withheldFindings };
}

/**
 * ` (file:line)` for a record that carries a file, ` (file)` when it has no
 * line, empty when it has neither (#739). The path is a string the scanned
 * tree chose, so it is rendered through the path escape the plain scan uses.
 */
function citeLocation(finding: SecurityFinding): string {
  if (!finding.file) return '';
  const line = finding.line !== undefined ? `:${finding.line}` : '';
  return ` (${escapePathForDisplay(finding.file)}${line})`;
}

/**
 * The evidence line the evaluator cites for one failing record: `checkId: `
 * first, then the description and the record's location (#739).
 */
export function controlEvidenceLine(finding: SecurityFinding): string {
  return `${finding.checkId}: ${finding.description}${citeLocation(finding)}`;
}

/**
 * The records a control's evidence lines were cited from (#670): a failing,
 * measured record whose own evidence line is one of the control's, by exact
 * equality. `records` must be the set the evaluator read (`allFindings`), so a
 * renderer consumes the assessor's record set instead of re-deriving it: a
 * checkId substring, a passed or fixed sibling of the same checkId, or a
 * failing record `result.findings` does not carry each made SARIF disagree
 * with the control it reported.
 */
export function failingRecordsForControl<T extends SecurityFinding>(
  evidence: ReadonlyArray<string>,
  records: ReadonlyArray<T>,
): T[] {
  const cited = new Set(evidence);
  return records.filter(
    (f) => !f.notApplicable && !f.passed && cited.has(controlEvidenceLine(f)),
  );
}

/**
 * The machine-readable ref for one failing record (#673): its checkId, and
 * its file and line when it carries them. Raw values, not display-escaped:
 * JSON serialization is the escape on that channel.
 */
function failingRecordRef(checkId: string, finding: SecurityFinding): BenchmarkFailingRecord {
  return {
    checkId,
    ...(finding.file ? { file: finding.file } : {}),
    ...(finding.file && finding.line !== undefined ? { line: finding.line } : {}),
    ...(finding.alsoReportedBy?.length
      ? { alsoReportedBy: finding.alsoReportedBy.map((r) => ({ checkId: r.checkId, count: r.count })) }
      : {}),
  };
}


export function generateBenchmarkReport(
  findings: ReadonlyArray<SecurityFinding>,
  level: BenchmarkLevel,
  categoryFilter?: string,
  withheld?: BenchmarkWithheld,
): BenchmarkResult {
  // Get controls for the specified level
  let controls = getControlsForLevel(level);

  // Filter by category if specified
  if (categoryFilter) {
    const categoryControls = getControlsForCategory(categoryFilter);
    if (categoryControls.length === 0) {
      console.error(`Error: Unknown category '${escapeForDisplay(String(categoryFilter))}'.`);
      console.error(`Available categories: ${OASB_1_CATEGORIES.map((c: BenchmarkCategory) => c.name).join(', ')}`);
      process.exit(1); // exit-unsettled(#350/S056): reached from the tracked benchmark command via cli.ts import; conversion needs the module to stay cli-independent
    }
    controls = controls.filter((c: BenchmarkControl) => c.category.toLowerCase() === categoryFilter.toLowerCase());
  }

  // Build a multimap of checkId -> ALL its records, in emission order.
  // #637 — one checkId can legitimately carry several records (one per root
  // MCP config spelling, one per file for the per-file emitters). The
  // previous `Map.set` kept only the LAST record, so the verdict on a
  // multi-record checkId was an artifact of scanner emission order: a
  // failing `mcp.json` record followed by a clean `.mcp.json` record read
  // as passed. The fold over a checkId's records is the same join the loop
  // below already applies across a control's checkIds — any failure fails,
  // a measured record outranks an NA sibling, order-independent (ruling of
  // 2026-08-27).
  const findingsByCheckId = new Map<string, SecurityFinding[]>();
  for (const finding of findings) {
    const group = findingsByCheckId.get(finding.checkId);
    if (group) {
      group.push(finding);
    } else {
      findingsByCheckId.set(finding.checkId, [finding]);
    }
  }

  const rowsByCheck = new Map<string, WithheldRow[]>();
  for (const row of withheld?.rows ?? []) {
    const key = row.checkId.toUpperCase();
    const group = rowsByCheck.get(key);
    if (group) group.push(row);
    else rowsByCheck.set(key, [row]);
  }
  const ignoredChecks = new Set(
    (withheld?.ignored ?? []).map((id) => id.trim().toUpperCase()).filter((id) => id !== ''),
  );

  // Evaluate each control
  const controlResults: LocalControlResult[] = [];
  let suppressedCount = 0;
  let l1Passed = 0, l1Total = 0;
  let l2Passed = 0, l2Total = 0;
  let l3Passed = 0, l3Total = 0;
  let passedCount = 0, failedCount = 0, unverifiedCount = 0, notApplicableCount = 0;

  for (const control of controls) {
    let status: 'passed' | 'failed' | 'unverified' | 'not-applicable';
    const relatedFindings: string[] = [];
    const failingRecords: BenchmarkFailingRecord[] = [];
    const naSubjects: string[] = [];
    let remediation: string | undefined;
    const suppression = controlSuppression(control, rowsByCheck, ignoredChecks);

    if (control.checkIds.length === 0) {
      // No automated check maps to this control (manual, forward, or an
      // empty mapping): a person must verify it; never credited.
      status = 'unverified';
      unverifiedCount++;
      remediation = control.remediation;
    } else {
      // #639 — `verification` says whether the mapped checks are SUFFICIENT
      // to settle the control. `automated`: they are. `manual`/`forward`:
      // they are not, so their checks can only REFUTE it — a measured
      // failure fails the control (the violation is the control's own audit
      // step); a clean, absent-subject or missing record leaves it
      // `unverified`, never passed and never not-applicable, because
      // automation cannot confirm what the label says a person must.
      // Before this the manual/forward test ran BEFORE the record scan, so
      // a failing SEM-MCP-004 (2.1's wildcard-grant check) moved nothing.
      const refuteOnly = control.verification !== 'automated';
      // Check all mapped check IDs
      let hasMeasured = false;
      let hasFailure = false;
      let hasNotApplicable = false;
      for (const checkId of control.checkIds) {
        // #637 — every record of the checkId, not just the last one: each
        // failing record is cited (one evidence line per failing record, the
        // cardinality SARIF already has).
        for (const finding of findingsByCheckId.get(checkId) ?? []) {
          // #458 step 3 — the NA test comes FIRST: an NA record OMITS `passed`
          // (never false), so the `!finding.passed` test below read "subject
          // absent" as a failure and, before steps 1-2, the absent subject was
          // a pathless HIGH. The record contributes no pass/fail value; it
          // names its absent subject.
          if (finding.notApplicable) {
            hasNotApplicable = true;
            if (!naSubjects.includes(finding.notApplicable.subject)) {
              naSubjects.push(finding.notApplicable.subject);
            }
            continue;
          }
          hasMeasured = true;
          if (!finding.passed) {
            hasFailure = true;
            // #739 — the evidence line names the record's file:line when it
            // has one, so the benchmark cites the same location the plain
            // scan does. The SARIF writer joins records to controls by this
            // exact line (failingRecordsForControl, #670).
            relatedFindings.push(controlEvidenceLine(finding));
            // #673 — the same record, machine-readable, so a JSON consumer
            // attributes a per-file failure without parsing the line above.
            failingRecords.push(failingRecordRef(checkId, finding));
            if (finding.fix) {
              remediation = remediation || finding.fix;
            }
          }
        }
      }
      // Resolution: a measured failure fails the control whatever its
      // verification; a refute-only control with no failure is unverified;
      // an automated control is passed only when something MEASURED clean
      // (a measured record outranks an NA sibling — a control with one
      // check that measured and one whose subject is absent WAS measured),
      // `not-applicable` only when NA records are all it has, and nothing
      // at all stays `unverified` — a type-scoped-off check leaves NO
      // record, and crediting that as anything would relaunder the absence
      // #458 removed.
      if (hasFailure) {
        status = 'failed';
        failedCount++;
        remediation = remediation || control.remediation;
      } else if (suppression) {
        // A check this control maps to was set aside by the person running
        // the scan. What it would have reported is not known to the assessor,
        // so the control is neither credited nor counted: unverified, outside
        // every denominator, and marked so every channel names it.
        status = 'unverified';
        unverifiedCount++;
        suppressedCount++;
        remediation = control.remediation;
      } else if (refuteOnly) {
        status = 'unverified';
        unverifiedCount++;
        remediation = control.remediation;
      } else if (hasMeasured) {
        status = 'passed';
        passedCount++;
      } else if (hasNotApplicable) {
        status = 'not-applicable';
        notApplicableCount++;
      } else {
        status = 'unverified';
        unverifiedCount++;
        remediation = control.remediation;
      }
    }

    // Count by level for compliance calculation
    // Positive gate (#458 step 3): only a MEASURED status enters a level
    // denominator. `not-applicable` leaves it exactly like `unverified`.
    if (control.scored && (status === 'passed' || status === 'failed')) {
      if (control.level === 'L1') {
        l1Total++;
        if (status === 'passed') l1Passed++;
      } else if (control.level === 'L2') {
        l2Total++;
        if (status === 'passed') l2Passed++;
      } else if (control.level === 'L3') {
        l3Total++;
        if (status === 'passed') l3Passed++;
      }
    }

    controlResults.push({ control, status, findings: relatedFindings, failingRecords, remediation, naSubjects, suppression });
  }

  // Compliance percentages. #458 step 0 — a level with no scored control
  // that produced a result has no figure: `null`, never a default. The two
  // L3 controls (3.5, 8.4) have no automated check, so `l3Compliance` was the
  // old `: 100` default on every target and the L3 ladder read it as perfect
  // (the sentence in #513's title); a category with no scored control read
  // `Rating: Certified` beside `Compliance: 0% (0/0)` because the overall
  // figure defaulted to 0 five lines below — the opposite default for the
  // same case. Rulings of 2026-08-11 and 2026-08-25: zero denominator => null,
  // renders "not assessed", never feeds the ladder, never Not Passing.
  const pct = (passed: number, total: number): number | null =>
    total > 0 ? Math.round((passed / total) * 100) : null;
  const l1Compliance = pct(l1Passed, l1Total);
  const l2Compliance = pct(l2Passed, l2Total);
  const l3Compliance = pct(l3Passed, l3Total);
  const totalScored = l1Total + l2Total + l3Total;
  const totalPassed = l1Passed + l2Passed + l3Passed;
  const overallCompliance = pct(totalPassed, totalScored);

  // Group results by category
  const categoryResults: BenchmarkCategoryResult[] = [];
  for (const category of OASB_1_CATEGORIES) {
    if (categoryFilter && category.name.toLowerCase() !== categoryFilter.toLowerCase()) continue;

    const catControls = controlResults.filter((r: LocalControlResult) => r.control.category === category.name);
    if (catControls.length === 0) continue;

    const passed = catControls.filter((r: LocalControlResult) => r.status === 'passed').length;
    const failed = catControls.filter((r: LocalControlResult) => r.status === 'failed').length;
    const unverified = catControls.filter((r: LocalControlResult) => r.status === 'unverified').length;
    const notApplicable = catControls.filter((r: LocalControlResult) => r.status === 'not-applicable').length;
    const suppressed = catControls.filter((r: LocalControlResult) => r.status === 'unverified' && r.suppression).length;
    // #615 — the same zero-denominator rule as the level grain above: a
    // category with no measured control has no figure. The old `: 0` put
    // `"compliance": 0` beside `"passed": 0, "failed": 0` on `--json` and
    // `--format asp`, a failing grade for controls nobody measured.
    const compliance = pct(passed, passed + failed);

    categoryResults.push({
      category: category.name,
      compliance,
      passed,
      failed,
      unverified,
      notApplicable,
      ...(suppressed > 0 ? { suppressed } : {}),
      controls: catControls.map((r: LocalControlResult) => ({
        controlId: r.control.id,
        name: r.control.name,
        level: r.control.level,
        status: r.status,
        findings: r.findings,
        failingRecords: r.failingRecords,
        remediation: r.remediation,
        // #418 — the catalogue's verification procedure had no reader on any
        // channel. It is the answer for exactly the controls the scan leaves
        // open, so it rides on those records and nowhere else.
        ...(r.status === 'unverified' && r.control.audit ? { audit: r.control.audit } : {}),
        ...(r.status === 'not-applicable' && r.naSubjects?.length ? { notApplicableSubjects: r.naSubjects } : {}),
        ...(r.suppression ? { suppressed: r.suppression } : {}),
        // The catalogue's framework mappings, last so every earlier key keeps
        // its place. A copy: the result is handed to callers, and the
        // catalogue is one shared object.
        ...(r.control.frameworkMappings
          ? { frameworkMappings: copyFrameworkMappings(r.control.frameworkMappings) }
          : {}),
      })),
    });
  }

  // Every control in the assessed scope (`controls`: L1 up to `level`, in the
  // selected category) that produced no result. A passing word needs 0.
  const rating = calculateRating(l1Compliance, l2Compliance, l3Compliance, level, unverifiedCount);

  return {
    benchmark: OASB_1_NAME,
    version: OASB_1_VERSION,
    level,
    timestamp: new Date(),
    compliance: overallCompliance,
    l1Compliance,
    l2Compliance,
    l3Compliance,
    rating,
    categories: categoryResults,
    totalControls: controls.length,
    passedControls: passedCount,
    failedControls: failedCount,
    unverifiedControls: unverifiedCount,
    notApplicableControls: notApplicableCount,
    ...(suppressedCount > 0 ? { suppressedControls: suppressedCount } : {}),
  };
}

