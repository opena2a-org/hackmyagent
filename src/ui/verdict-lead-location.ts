/**
 * Whether the Verdict line names a finding's file after its name (#1111).
 *
 * The Verdict formats its lead finding as `<name> in <file>`. `GIT-001
 * Missing .gitignore` carries `file: '.gitignore'`, the file `secure --fix`
 * writes, so the line read `Missing .gitignore in .gitignore.` about a file
 * that is not there. A failed GIT-001 always means the file is absent, so for
 * it the Verdict gives the name alone: `Missing .gitignore.`
 *
 * Decided by the check ID, a constant of this repository. The finding, its
 * severity, its entry in the Findings list and its `file` in `--json` are the
 * same as before; only the ` in <file>` after its name on the Verdict line is
 * left off.
 */
const NAMES_AN_ABSENT_FILE: ReadonlySet<string> = new Set(['GIT-001']);

export function verdictNamesFile(checkId: string | undefined): boolean {
  return checkId === undefined || !NAMES_AN_ABSENT_FILE.has(checkId);
}
