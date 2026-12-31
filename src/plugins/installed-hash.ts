/**
 * The `installed_hash` skill frontmatter field: its one writer and its one
 * reader.
 *
 * SUPPLY-004 in the static scanner reads the field here, and
 * `fix-all --with-aim` writes it here, so the two agree on the bytes the value
 * covers. The value is `sha256:<64 lowercase hex>`, the sha256 of the file's
 * canonical bytes:
 *
 *   1. the file as UTF-8 text, without a trailing signcrypt block (the block
 *      is written after the field, and signing must not change what the field
 *      covers). Only a block made of nothing but the signcrypt fields is left
 *      out; anything else between the markers is content, and is covered;
 *   2. without an opena2a-guard pin, in each of the two forms the scanner
 *      reads (the multi-line block with `pinned_hash:`, and the one-line
 *      `<!-- opena2a-guard hash=".." signed=".." -->`). A pin covers the
 *      `installed_hash` line and is rewritten in place when the file is
 *      pinned again, so a value that covered the pin could never hold beside
 *      it. Only the pin SKILL-019 reads is left out, and only when it is
 *      exactly what its writer produces: the known keys, each value of its
 *      strict shape, nothing else inside (`exactGuardPinSpans` in
 *      src/hardening/guard-pin.ts, beside the patterns that check reads
 *      with). Any other comment that looks like a pin is content, and is
 *      covered;
 *   3. with every `installed_hash:` line of the leading `---` frontmatter
 *      removed (a value cannot cover itself).
 *
 * Nothing else is normalized: line endings, whitespace and every other field
 * are covered as they are, and so are the bytes on each side of a pin.
 */
import { isDeepStrictEqual } from 'node:util';
import { sha256Hex, stripExactSigncryptBlock, stripSigncryptBlock } from './signcrypt-block';
import { exactGuardPinSpans } from '../hardening/guard-pin';
import { declaredPurposeText, frontmatterText } from '../nanomind-core/compiler/semantic-compiler';
import { parseArtifact } from '../nanomind-core/ingestion/artifact-parser';

/** The same frontmatter match the SUPPLY-* checks use. */
const FRONTMATTER = /^---\n([\s\S]*?)\n---/;
const FIELD_LINE = /^installed_hash:/;
const VALUE = /^sha256:([0-9a-f]{64})$/;

export type InstalledHashState =
  /** No `installed_hash:` line in the frontmatter (or no frontmatter). */
  | 'missing'
  /** More than one `installed_hash:` line: two readings of one file; take neither. */
  | 'duplicate'
  /** The value is not `sha256:` and 64 lowercase hex digits. */
  | 'malformed'
  /** A well-formed value that is not the hash of the file's canonical bytes. */
  | 'mismatch'
  /** The file's text stopped the reading (`whereReadable`): no value was checked, so none holds. */
  | 'unreadable'
  | 'match';

type Span = [number, number];

/**
 * What `read` gives, or `unreadable` when it throws.
 *
 * Every reading SUPPLY-004 makes of a skill file goes through here, in the
 * static scan and in `fix-all --with-aim` alike. The text of a skill file is
 * its author's, and the readings below run patterns and a YAML load over it:
 * a line of several megabytes can exhaust a pattern's stack, and that throws.
 * A throw that left this module would end the scan of every file, and the
 * findings of every other check with it. So a file that cannot be read is a
 * file whose `installed_hash` does not hold: SUPPLY-004 is reported on it as
 * failed, nothing is written into it, and the scan goes on.
 */
export function whereReadable<T>(read: () => T, unreadable: T): T {
  try {
    return read();
  } catch {
    return unreadable;
  }
}

/**
 * The `installed_hash:` lines of the frontmatter text `inner`, which starts
 * at `offset`, each run with one line break beside it: what is left reads as
 * the other lines joined as they were.
 */
function fieldLineSpans(inner: string, offset: number): Span[] {
  const lines = inner.split('\n');
  const starts: number[] = [];
  let at = offset;
  for (const line of lines) {
    starts.push(at);
    at += line.length + 1;
  }
  const spans: Span[] = [];
  for (let i = 0; i < lines.length; i++) {
    if (!FIELD_LINE.test(lines[i])) continue;
    let last = i;
    while (last + 1 < lines.length && FIELD_LINE.test(lines[last + 1])) last++;
    if (last + 1 < lines.length) spans.push([starts[i], starts[last + 1]]);
    else spans.push([i > 0 ? starts[i] - 1 : starts[i], offset + inner.length]);
    i = last;
  }
  return spans;
}

/** `text` with every span left out. */
function without(text: string, spans: Span[]): string {
  let out = '';
  let at = 0;
  for (const [start, end] of [...spans].sort((a, b) => a[0] - b[0])) {
    if (start > at) out += text.slice(at, start);
    at = Math.max(at, end);
  }
  return out + text.slice(at);
}

/** The sha256, in hex, of the bytes `installed_hash` covers. */
export function computeInstalledHash(content: string): string {
  const body = stripExactSigncryptBlock(content);
  // The pins and the field lines are both found in the same text, the one the
  // scanner reads them from, so leaving one out never changes where the other is.
  const cuts: Span[] = exactGuardPinSpans(body);
  const fm = FRONTMATTER.exec(body);
  if (fm) cuts.push(...fieldLineSpans(fm[1], '---\n'.length));
  return sha256Hex(without(body, cuts));
}

export function readInstalledHash(content: string): InstalledHashState {
  return whereReadable<InstalledHashState>(() => {
    const fm = FRONTMATTER.exec(content);
    const fields = fm ? fm[1].split('\n').filter((line) => FIELD_LINE.test(line)) : [];
    if (fields.length === 0) return 'missing';
    if (fields.length > 1) return 'duplicate';
    const value = VALUE.exec(fields[0].slice('installed_hash:'.length).trim());
    if (!value) return 'malformed';
    return value[1] === computeInstalledHash(content) ? 'match' : 'mismatch';
  }, 'unreadable');
}

/**
 * The content with one `installed_hash` field over it, as the last line of its
 * frontmatter. A file with no frontmatter gets one holding only the field. A
 * trailing signcrypt block is dropped: the field changes the bytes the block
 * covers, so the caller signs the result again.
 *
 * Null when the file opens like frontmatter the scanner does not read (CRLF
 * line endings, a byte order mark, no closing `---`, nothing between the two
 * `---` lines): a second frontmatter above it would hide the fields it has.
 */
export function withInstalledHash(content: string): string | null {
  let body = stripSigncryptBlock(content);
  // A block under the one dropped would become the trailing one, and the
  // reader would then leave out bytes the value was computed over.
  for (let next = stripExactSigncryptBlock(body); next !== body; next = stripExactSigncryptBlock(body)) body = next;
  const fm = FRONTMATTER.exec(body);
  if (fm ? /^---\s*(?:\n|$)/.test(fm[1]) : /^(?:\uFEFF|---)/.test(body)) return null;
  const kept = fm ? fm[1].split('\n').filter((line) => !FIELD_LINE.test(line)) : [];
  const before = `---\n${kept.map((line) => `${line}\n`).join('')}installed_hash: sha256:`;
  const after = fm ? `\n---${body.slice(fm[0].length)}` : `\n---\n${body}`;
  // The field's own line is not covered, so any value gives the same hash.
  return `${before}${computeInstalledHash(`${before}${after}`)}${after}`;
}

/** The message SUPPLY-004 gives for each state. */
export function describeInstalledHash(state: InstalledHashState): string {
  switch (state) {
    case 'match':
      return 'Skill has installed_hash for integrity verification';
    case 'missing':
      return 'Skill lacks installed_hash - cannot detect version drift or tampering';
    case 'duplicate':
      return 'Skill frontmatter has more than one installed_hash line - neither is used';
    case 'malformed':
      return 'Skill installed_hash is not sha256: followed by 64 lowercase hex digits';
    case 'mismatch':
      return 'Skill installed_hash does not match its content - the skill changed after the hash was written';
    case 'unreadable':
      return 'Skill could not be read for its installed_hash - cannot detect version drift or tampering';
  }
}

export const REWRITE_INSTALLED_HASH =
  'Review the skill for changes made since its installed_hash was written, then delete the installed_hash line and run hackmyagent fix-all --with-aim to write it again.';
export const REPAIR_FRONTMATTER =
  'Make the frontmatter readable: a --- line first in the file, the fields, a closing --- line, LF line endings and no byte order mark. Then run hackmyagent fix-all --with-aim to write the installed_hash.';

export const DECLARE_PURPOSE =
  'Add a description field to the skill\'s frontmatter, then run hackmyagent fix-all --with-aim to write the installed_hash. ' +
  'The command writes the field only where the skill\'s declared purpose stays as the scan read it, and this skill\'s frontmatter has no description to hold it.';

export const PLAIN_FRONTMATTER =
  'Lay the frontmatter out as key: value lines with its top-level keys in the first column, between a --- line first in the file and a closing --- line, ' +
  'with no braces around it and no ... line in it, and take out any installed_hash key written in quotes. Then run hackmyagent fix-all --with-aim to write the installed_hash. ' +
  'The command writes the field only where the scan loads every other field of the frontmatter as it did before the write, and it would not here.';

/**
 * True when the frontmatter the scan loads from `written` is the one it loads
 * from `content` with one more key, `installed_hash`, holding the value just
 * written. The scan loads the frontmatter as YAML (`parseArtifact`), and that
 * load gives the capabilities a skill declares. A line added in the first
 * column is not a key of every YAML document: under indented keys, after a
 * flow mapping or beside a quoted `"installed_hash"` key the document no
 * longer loads, and every field it declared would be read as absent.
 */
function frontmatterStaysAsLoaded(content: string, written: string): boolean {
  const before = parseArtifact(content).frontmatter ?? {};
  const after = parseArtifact(written).frontmatter;
  if (after === undefined || Object.prototype.hasOwnProperty.call(before, 'installed_hash')) return false;
  const { installed_hash: loaded, ...others } = after;
  const value = frontmatterText(loaded);
  const line = FRONTMATTER.exec(written)?.[1].split('\n').find((l) => FIELD_LINE.test(l));
  return value !== undefined
    && line === `installed_hash: ${value}`
    && isDeepStrictEqual(others, before);
}

/**
 * Why `fix-all --with-aim` leaves a file with no `installed_hash` as it is, as
 * the action that lets it write; undefined when it writes.
 *
 * The field is a line of the file, and the scan reads it like any other. A
 * write by this tool must not change what the scan reports of the rest of the
 * file, so the field is written only where two readings are the same with the
 * field as without it: the frontmatter the scan loads, which holds the
 * capabilities the skill declares (AST-CAP-002, AST-SCOPE-001), and the
 * declared purpose the purpose checks (AST-SCOPE-001, AST-SCOPE-003) compare
 * those capabilities with.
 *
 * A file whose text stops either reading is left as it is, with its
 * frontmatter named as what to repair (`whereReadable`).
 */
export function installedHashBlocker(content: string): string | undefined {
  return whereReadable<string | undefined>(() => {
    const written = withInstalledHash(content);
    if (written === null) return REPAIR_FRONTMATTER;
    if (!frontmatterStaysAsLoaded(content, written)) return PLAIN_FRONTMATTER;
    if (declaredPurposeText(written) !== declaredPurposeText(content)) return DECLARE_PURPOSE;
    return undefined;
  }, REPAIR_FRONTMATTER);
}

/** What clears SUPPLY-004 on this file. */
export function installedHashFix(content: string): string {
  const state = readInstalledHash(content);
  if (state === 'unreadable') return REPAIR_FRONTMATTER;
  if (state !== 'missing' && state !== 'match') return REWRITE_INSTALLED_HASH;
  const blocker = state === 'missing' ? installedHashBlocker(content) : undefined;
  if (blocker) return blocker;
  return 'hackmyagent fix-all --with-aim — signs skills, heartbeats, and agent DNA with AIM keys so tamper detection works on every scan.';
}
