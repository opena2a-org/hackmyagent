/**
 * The second read of a file's commands: each command as the shell would run
 * it, handed out line by line with the source lines it was written on.
 *
 * The command rules are regular expressions over one line of the source, so a
 * command name the shell puts together (`cu""rl`, `c\url`, `cu\` + `rl` on the
 * next line, `$a$b` after `a=cu; b=rl`) is a word they never see.
 * `shell-canonicalize.ts` writes a shell text with those steps done. This
 * module cuts that spelling into lines a rule can read and says, for each,
 * which source lines it came from.
 *
 * ## It only adds
 *
 * A line is handed out only when it differs from what the source wrote there,
 * and what a rule finds on it is a finding of its own, marked as such
 * (`CANONICAL_READ_KEY` in `details`). The first read of the source is not
 * touched, and a marked finding is kept out of every place where one finding
 * stands for another: the decode pass's set of rules that already fired on a
 * file, the semantic merge's index of static findings, the base side of a
 * change-scoped scan, where it can only answer another marked finding, and
 * the two analyst stages of `--nanomind`: it does not count a file as flagged
 * for the coverage sweep, and it takes a place among the ten findings the
 * analyst reads only when the findings made from the source leave one free.
 *
 * ## What is read
 *
 * A skill file is Markdown with shell in it, not a shell text, so one reading
 * is not enough: an apostrophe in a sentence opens a quote for the reading of
 * the whole file. The text is read three ways and the lines are put together:
 *
 * - the whole file, so that a variable set in one place is known in another;
 * - each fenced block on its own, so that prose before it cannot quote it;
 * - each line on its own, together with the lines a trailing backslash joins
 *   to it, so that nothing written on another line can quote it.
 *
 * ## Bounds
 *
 * Each reading is linear in the text. The three readings of one file share
 * one expansion budget (`MAX_EXPANDED_CHARS`); when it is spent the remaining
 * expansions are kept as written and `haltedAtBound` is set. A canonical line
 * longer than `maxLineLength` is never handed out: it is counted in
 * `overLimit`, so the caller can say it was not read.
 */
import { canonicalizeShellSegments, MAX_EXPANDED_CHARS } from './shell-canonicalize';

/** The key, in a finding's `details`, that marks a finding made from the second read. */
export const CANONICAL_READ_KEY = 'canonicalRead';

/** What a finding made from the second read carries under `CANONICAL_READ_KEY`. */
export interface CanonicalReadDetails {
  /** The command as it was read. */
  command: string;
  /** First and last source line the command was written on, counted from 1. */
  line: number;
  endLine: number;
}

/** The mark of a finding made from the second read, or undefined for any other finding. */
export function canonicalReadOf(finding: { details?: Record<string, unknown> }): CanonicalReadDetails | undefined {
  const mark = finding.details?.[CANONICAL_READ_KEY];
  if (typeof mark !== 'object' || mark === null) return undefined;
  const { command, line, endLine } = mark as Partial<CanonicalReadDetails>;
  if (typeof command !== 'string' || typeof line !== 'number' || typeof endLine !== 'number') return undefined;
  return { command, line, endLine };
}

export interface CanonicalCommandLine {
  /** One line of the canonical spelling, different from the source. */
  text: string;
  /** First and last source line it was written on, counted from 1. */
  line: number;
  endLine: number;
}

export interface CanonicalCommandRead {
  /** From the narrowest reading to the widest: single lines, fenced blocks, the whole file. */
  lines: CanonicalCommandLine[];
  /** Commands whose canonical line is longer than the limit. None of them is in `lines`. */
  overLimit: number;
  /** True when the expansion budget was spent and some expansion was kept as written. */
  haltedAtBound: boolean;
}

const FENCE_RE = /^\s*(`{3,}|~{3,})/;

/** True when the line ends with a backslash that is not itself escaped. */
function continues(line: string): boolean {
  let n = line.length;
  while (n > 0 && line[n - 1] === '\\') n--;
  return (line.length - n) % 2 === 1;
}

/**
 * The canonical command lines of `content` that differ from the source, each
 * with its source lines. No line longer than `maxLineLength` is returned.
 */
export function readCanonicalCommands(content: string, maxLineLength: number): CanonicalCommandRead {
  // A line break is a line break however it is written; the line count does not change.
  const text = content.replace(/\r\n/g, '\n');
  const sourceLines = text.split('\n');
  const lines: CanonicalCommandLine[] = [];
  const seen = new Set<string>();
  // Source lines on which a canonical line over the limit begins. The readings
  // go from the narrowest to the widest, so a wider one that covers a line
  // already counted is the same command read again.
  const overAt = new Uint8Array(sourceLines.length + 2);
  let overLimit = 0;
  let budget = MAX_EXPANDED_CHARS;
  let haltedAtBound = false;

  /** Reads `unit`, whose first line is line `first` of the file. */
  const readUnit = (unit: string, first: number): void => {
    const result = canonicalizeShellSegments(unit, budget);
    budget -= result.expanded;
    if (result.haltedAtBound) haltedAtBound = true;
    for (const segment of result.segments) {
      if (segment.text === segment.source) continue;
      const canonical = segment.text.split('\n');
      const written = segment.source.split('\n');
      // With as many lines after as before, each line is taken for the one in its place.
      const inPlace = canonical.length === written.length;
      for (let k = 0; k < canonical.length; k++) {
        const line = canonical[k];
        if (line.trim() === '') continue;
        if (inPlace && line.trim() === written[k].trim()) continue;
        const from = first - 1 + (inPlace ? segment.line + k : segment.line);
        const to = first - 1 + (inPlace ? segment.line + k : segment.endLine);
        if (line.length > maxLineLength) {
          let counted = false;
          for (let at = from; at <= to && !counted; at++) counted = overAt[at] === 1;
          if (!counted) {
            overAt[from] = 1;
            overLimit++;
          }
          continue;
        }
        const key = `${from}\0${to}\0${line}`;
        if (seen.has(key)) continue;
        seen.add(key);
        lines.push({ text: line, line: from, endLine: to });
      }
    }
  };

  // Each line, with the lines a trailing backslash joins to it.
  for (let n = 0; n < sourceLines.length; ) {
    let end = n;
    while (end + 1 < sourceLines.length && continues(sourceLines[end])) end++;
    readUnit(end === n ? sourceLines[n] : sourceLines.slice(n, end + 1).join('\n'), n + 1);
    n = end + 1;
  }

  // Each fenced block. A fence nothing closes runs to the end of the file.
  let open = -1;
  let fence = '';
  for (let n = 0; n <= sourceLines.length; n++) {
    const match = n < sourceLines.length ? FENCE_RE.exec(sourceLines[n]) : null;
    if (open === -1) {
      if (match !== null) {
        open = n;
        fence = match[1][0];
      }
    } else if (n === sourceLines.length || (match !== null && match[1][0] === fence)) {
      if (n > open + 1) readUnit(sourceLines.slice(open + 1, n).join('\n'), open + 2);
      open = -1;
    }
  }

  // The whole file.
  readUnit(text, 1);

  return { lines, overLimit, haltedAtBound };
}
