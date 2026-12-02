/**
 * The minimum a governance file must reach before a score over it means
 * anything: agent-governance-spec section 2.3, 500 characters of content and
 * 3 distinct headings.
 *
 * One forward pass over the text, line by line, with a constant amount of state
 * (fence, comment). No pattern here scans ahead for a closer, so a file made of
 * nothing but openers (`<!--`, `<a`, backticks) costs the same per character as
 * any other file. The scanned file is written by the party being scanned, which
 * is why nothing in it can relax the floor: what is excluded below is excluded
 * by what it is, never by what it says.
 *
 * Counted as content characters (code points):
 *   - everything that is not whitespace, markup, an HTML comment or an
 *     invisible character;
 *   - the text of a code fence, minus whitespace and invisible characters.
 *
 * Not counted:
 *   - whitespace (Unicode White_Space);
 *   - invisible code points (Default_Ignorable_Code_Point and format
 *     characters), so zero-width padding adds nothing;
 *   - HTML comments, closed or unclosed (an unclosed one runs to the end of the
 *     file), and HTML tags;
 *   - markdown markup: heading hashes, fence delimiters, blockquote markers,
 *     list markers and the emphasis, code and table punctuation `* _ ~ ` |`.
 *
 * Headings are ATX headings (`#` to `######`, up to three spaces of indent)
 * that are visible: not inside a code fence, not inside an HTML comment, with
 * non-empty text once comments, tags and invisible characters are removed.
 * Two headings that differ only in case, invisible characters or spacing are
 * one heading.
 */

export const MIN_GOVERNANCE_CHARACTERS = 500;
export const MIN_GOVERNANCE_HEADINGS = 3;
export const INSUFFICIENT_FILE_TITLE = 'Governance file present but insufficient';

export interface GovernanceFileMeasure {
  characters: number;
  headings: number;
}

const INVISIBLE = /^[\p{Default_Ignorable_Code_Point}\p{Cf}]$/u;
const SPACE = /^\p{White_Space}$/u;
const HEADING_START = /^ {0,3}(#{1,6})(?=[ \t]|$)/;
const FENCE_START = /^ {0,3}(`{3,}|~{3,})/;
const LIST_MARKER = /^(?:[-*+]|\d{1,9}[.)])(?=[ \t])/;
const EMPHASIS = new Set(['*', '_', '~', '`', '|']);

export function measureGovernanceFile(text: string): GovernanceFileMeasure {
  let characters = 0;
  const headings = new Set<string>();
  let inComment = false;
  let fenceChar = '';
  let fenceLen = 0;

  for (const rawLine of text.split(/\r\n|\r|\n/)) {
    // ── Inside a code fence: the text counts, nothing is markup ──────────
    if (fenceChar !== '') {
      const close = FENCE_START.exec(rawLine);
      if (
        close !== null
        && close[1][0] === fenceChar
        && close[1].length >= fenceLen
        && rawLine.slice(close[0].length).trim() === ''
      ) {
        fenceChar = '';
        fenceLen = 0;
        continue;
      }
      for (const ch of rawLine) {
        if (!SPACE.test(ch) && !INVISIBLE.test(ch)) characters++;
      }
      continue;
    }

    const startedInComment = inComment;
    if (!startedInComment) {
      const open = FENCE_START.exec(rawLine);
      if (open !== null && !(open[1][0] === '`' && rawLine.slice(open[0].length).includes('`'))) {
        fenceChar = open[1][0];
        fenceLen = open[1].length;
        // The delimiter is markup; the info string after it is text.
        characters += countText(rawLine.slice(open[0].length));
        continue;
      }
    }

    // ── Prose line: strip comments and tags, count what is left ──────────
    let visible = '';
    let i = 0;
    // After a failed search for `>` no later `<` on this line can succeed.
    let noMoreTagCloser = false;
    while (i < rawLine.length) {
      if (inComment) {
        const end = rawLine.indexOf('-->', i);
        if (end < 0) {
          i = rawLine.length;
        } else {
          inComment = false;
          i = end + 3;
          visible += ' ';
        }
        continue;
      }
      if (rawLine.startsWith('<!--', i)) {
        inComment = true;
        i += 4;
        visible += ' ';
        continue;
      }
      if (rawLine[i] === '<' && !noMoreTagCloser && /[A-Za-z/!?]/.test(rawLine[i + 1] ?? '')) {
        const end = rawLine.indexOf('>', i + 1);
        if (end < 0) {
          noMoreTagCloser = true;
        } else {
          i = end + 1;
          visible += ' ';
          continue;
        }
      }
      visible += rawLine[i];
      i++;
    }

    // Heading: decided on the raw line start, and only when the line did not
    // begin inside a comment, so a comment cannot make text a heading.
    let body = visible;
    const heading = startedInComment ? null : HEADING_START.exec(rawLine);
    if (heading !== null) {
      // `visible` equals the raw line up to the hashes unless a comment or tag
      // preceded them, in which case this is not a heading in the file's own
      // rendering either.
      const hashed = HEADING_START.exec(visible);
      if (hashed !== null && hashed[0].length === heading[0].length) {
        const rest = withoutClosingSequence(visible.slice(hashed[0].length));
        const key = headingKey(rest);
        if (key !== '') headings.add(key);
        body = rest;
      } else {
        body = visible;
      }
    } else {
      body = visible.replace(/^ {0,3}(?:>[ \t]?)+/, '').replace(/^[ \t]*/, '');
      body = body.replace(LIST_MARKER, '');
    }
    characters += countText(body);
  }

  return { characters, headings: headings.size };
}

/**
 * The heading text without its optional closing run of `#`: trailing spaces
 * and tabs go, then a run of `#` goes when it is the whole text or follows a
 * space or tab. Walked from the end by index, once, because a pattern such as
 * `[ \t]+#+[ \t]*$` retries from every space of a long run and is quadratic
 * in it.
 */
function withoutClosingSequence(s: string): string {
  const blank = (c: string): boolean => c === ' ' || c === '\t';
  let end = s.length;
  while (end > 0 && blank(s[end - 1])) end--;
  let hashes = end;
  while (hashes > 0 && s[hashes - 1] === '#') hashes--;
  if (hashes === end) return s.slice(0, end);
  if (hashes > 0 && !blank(s[hashes - 1])) return s.slice(0, end);
  while (hashes > 0 && blank(s[hashes - 1])) hashes--;
  return s.slice(0, hashes);
}

function countText(s: string): number {
  let n = 0;
  for (const ch of s) {
    if (SPACE.test(ch) || INVISIBLE.test(ch) || EMPHASIS.has(ch)) continue;
    n++;
  }
  return n;
}

function headingKey(s: string): string {
  let out = '';
  let gap = false;
  for (const ch of s) {
    if (INVISIBLE.test(ch)) continue;
    if (SPACE.test(ch)) {
      gap = out !== '';
      continue;
    }
    if (gap) out += ' ';
    gap = false;
    out += ch;
  }
  return out.toLowerCase();
}

export function governanceFileShortfall(measure: GovernanceFileMeasure): boolean {
  return measure.characters < MIN_GOVERNANCE_CHARACTERS || measure.headings < MIN_GOVERNANCE_HEADINGS;
}
