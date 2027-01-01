/**
 * The counts on the `secure-nemoclaw` Checks line and in its `--json` (#1111).
 *
 * The line printed its total from the list before the semantic merge and its
 * issues from the list after it, so one tree read `53 total | 60 issues`
 * while `--json` said `totalChecks: 60`. Every count now comes from one list,
 * and each record of that list is counted exactly once:
 *
 *   - `passed`: the check reported a pass;
 *   - `issues`: the check measured its subject and did not pass;
 *   - `notApplicable`: the check measured nothing (a record with no severity,
 *     #458), so it is neither an issue nor a pass.
 *
 * `issues.length + passed.length + notApplicable.length` is the list's length.
 */
import { isMeasured } from './verdict-band';
import type { Severity } from '../hardening/security-check';

export interface CheckPartition<T> {
  issues: Array<T & { severity: Severity }>;
  passed: T[];
  notApplicable: T[];
}

export function partitionChecks<T extends { severity?: Severity; passed?: boolean }>(
  findings: readonly T[],
): CheckPartition<T> {
  const issues: Array<T & { severity: Severity }> = [];
  const passed: T[] = [];
  const notApplicable: T[] = [];
  for (const f of findings) {
    if (f.passed) passed.push(f);
    else if (isMeasured(f)) issues.push(f);
    else notApplicable.push(f);
  }
  return { issues, passed, notApplicable };
}

/** The Checks line, without its trailing newline. */
export function checksLine(counts: { issues: number; passed: number; notApplicable: number }): string {
  const total = counts.issues + counts.passed + counts.notApplicable;
  return `Checks: ${total} total | ${counts.issues} issue${counts.issues === 1 ? '' : 's'} | ${counts.passed} passed`
    + (counts.notApplicable > 0 ? ` | ${counts.notApplicable} not applicable` : '');
}
