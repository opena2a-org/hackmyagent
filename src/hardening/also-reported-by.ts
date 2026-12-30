/**
 * The record a finding keeps of the other checks whose findings of the same
 * issue it took in.
 *
 * `mergeFindings` (`src/nanomind-core/scanner-bridge.ts`) shows one issue
 * once: a semantic finding that shares a file and an attack class with a
 * static finding is not added beside it. The static finding then names the
 * semantic check here, with how many of that check's findings it took in, so
 * a result says which other check found the issue.
 *
 * The record holds check ids and counts and nothing else. No message,
 * evidence, line or path of the finding taken in is copied, so it carries no
 * byte of the scanned content.
 */

/** One other check, and how many of its findings were taken in. */
export interface AlsoReportedBy {
  /** The id of the check whose finding was taken in. */
  checkId: string;
  /** How many findings of that check were taken in. At least 1. */
  count: number;
}

/**
 * `list` with one more finding of `checkId` counted. Returns a new list,
 * ordered by check id, so the order never depends on the order the findings
 * were met in.
 */
export function withAlsoReportedBy(
  list: readonly AlsoReportedBy[] | undefined,
  checkId: string,
): AlsoReportedBy[] {
  const next = (list ?? []).map((entry) => ({ checkId: entry.checkId, count: entry.count }));
  const existing = next.find((entry) => entry.checkId === checkId);
  if (existing) existing.count += 1;
  else next.push({ checkId, count: 1 });
  return next.sort((a, b) => (a.checkId < b.checkId ? -1 : a.checkId > b.checkId ? 1 : 0));
}

/**
 * The words a report adds after a finding's check id, or `''` for a finding
 * that took nothing in: `also reported by AST-X (1 finding), AST-Y (2
 * findings)`. `escape` is the channel's own escape for a check id.
 */
export function alsoReportedByPhrase(
  list: readonly AlsoReportedBy[] | undefined,
  escape: (checkId: string) => string = (checkId) => checkId,
): string {
  if (!list || list.length === 0) return '';
  const named = list.map(
    (entry) => `${escape(entry.checkId)} (${entry.count} ${entry.count === 1 ? 'finding' : 'findings'})`,
  );
  return `also reported by ${named.join(', ')}`;
}
