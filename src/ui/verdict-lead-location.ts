/**
 * Whether the Verdict line should name a finding's file after its name (#1111).
 *
 * The renderer formats the lead finding as `<name> in <file>`. `GIT-001
 * Missing .gitignore` carries `file: '.gitignore'` so the fix knows what to
 * write, and the line read `Missing .gitignore in .gitignore.` about a file
 * that does not exist. A failed GIT-001 means the file is absent (a repaired
 * one is reported as passed), so the location is never true for it.
 *
 * Keyed on the check ID alone, a constant of this repository: nothing the
 * scanned tree holds takes part. The finding itself, and its file in the
 * Findings list and in `--json`, are unchanged.
 */
const NAMES_AN_ABSENT_FILE: ReadonlySet<string> = new Set(['GIT-001']);

export function locationIsAbsentFile(checkId: string | undefined): boolean {
  return checkId !== undefined && NAMES_AN_ABSENT_FILE.has(checkId);
}
