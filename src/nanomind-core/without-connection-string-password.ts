/**
 * #538: what a merged finding is to a stage that rations its reading.
 *
 * Two stages of `orchestrate.ts` read a bounded part of a scan and choose that
 * part from the merged findings: the coverage sweep leaves a file with a high
 * or critical finding to the per-finding stage and reads ten of the others,
 * and the per-finding stage reads the ten findings of highest severity. The
 * finding for a password in a connection-string URL is reported beside what a
 * scan reported before it existed, so it takes no part in either choice: both
 * stages choose as they chose before, and the files and findings they read
 * are the ones they read then.
 *
 * `mergeFindings` (`scanner-bridge.ts`) writes the two marks below on the
 * entries of the merged list, on every route by which a connection-string
 * finding reaches it:
 *
 *   - the entry it adds for one carries `CONNECTION_STRING_PASSWORD_FINDING`;
 *   - a static finding whose severity one raised (the static URL-password
 *     finding of its line, or a static finding of its file and attack class)
 *     carries `SEVERITY_WITHOUT_CONNECTION_STRING_PASSWORD`: the severity the
 *     merge gives that finding when the connection-string findings are left
 *     out of it.
 *
 * Both marks are symbol-keyed and set by the merge alone. No text of a scanned
 * file can produce one, no JSON channel carries one, and an object spread
 * keeps them, so the copies the pass makes on the way to the stages hold them.
 */

import type { Severity } from '../hardening/security-check.js';
import { CONNECTION_STRING_PASSWORD_FINDING } from './analyzers/capability-analyzer.js';

/**
 * On a merged static finding whose severity a connection-string finding
 * raised: the severity the merge gives it without such findings.
 */
export const SEVERITY_WITHOUT_CONNECTION_STRING_PASSWORD: unique symbol =
  Symbol('severityWithoutConnectionStringPassword');

/** Mark the merged entry added for a connection-string finding. */
export function markConnectionStringPasswordEntry<F extends object>(finding: F): F {
  return Object.assign(finding, { [CONNECTION_STRING_PASSWORD_FINDING]: true as const });
}

/** A copy of a merged static finding that records its severity without connection-string findings. */
export function withSeverityWithoutConnectionStringPassword<F extends object>(finding: F, severity: Severity): F {
  return Object.assign({ ...finding }, { [SEVERITY_WITHOUT_CONNECTION_STRING_PASSWORD]: severity });
}

/** The severity recorded on a merged static finding, where one is. */
export function recordedSeverityWithoutConnectionStringPassword(finding: object): Severity | undefined {
  return (finding as { readonly [SEVERITY_WITHOUT_CONNECTION_STRING_PASSWORD]?: Severity })[
    SEVERITY_WITHOUT_CONNECTION_STRING_PASSWORD
  ];
}

/**
 * The finding as the merged list holds it when the connection-string findings
 * are left out: `undefined` for the entry added for one, the finding at its
 * recorded severity where one raised it, and otherwise the finding itself.
 */
export function withoutConnectionStringPassword<F extends { severity?: Severity }>(finding: F): F | undefined {
  const marks = finding as F & {
    readonly [CONNECTION_STRING_PASSWORD_FINDING]?: true;
    readonly [SEVERITY_WITHOUT_CONNECTION_STRING_PASSWORD]?: Severity;
  };
  if (marks[CONNECTION_STRING_PASSWORD_FINDING] === true) return undefined;
  const severity = marks[SEVERITY_WITHOUT_CONNECTION_STRING_PASSWORD];
  if (severity === undefined || severity === finding.severity) return finding;
  return { ...finding, severity };
}
