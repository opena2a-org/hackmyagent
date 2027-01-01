/**
 * The `installed_hash` skill frontmatter field: its one reader.
 *
 * SUPPLY-004 in the static scanner reads the field here, and
 * `fix-all --with-aim` writes it with the same `computeInstalledHash`
 * (src/plugins/installed-hash-write.ts), so the two agree on the bytes the
 * value covers. The value is `sha256:<64 lowercase hex>`, the sha256 of the
 * file as UTF-8 text, frontmatter included, taken in this order:
 *
 *   1. less an opena2a-guard pin, wherever it stands, in each of the two
 *      forms the scanner reads (the multi-line block with `pinned_hash:`, and
 *      the one-line `<!-- opena2a-guard hash=".." signed=".." -->`). A pin
 *      covers the `installed_hash` line and is written again whenever the
 *      file is pinned again, so a value that covered the pin could never hold
 *      beside it. Only the pin SKILL-019 reads is left out, and only when it
 *      is exactly what its writer produces: the known lines in the writer's
 *      order, each value of its strict shape, nothing else inside
 *      (`exactGuardPinSpans` in src/hardening/guard-pin.ts, beside the
 *      patterns that check reads with). Any other comment that looks like a
 *      pin is content, and is covered;
 *   2. then less every signcrypt block that stands at the end of what is
 *      left, one after another until none trails. The signature is a block at
 *      the end of the file, written after the field, and a file signed again
 *      after it was pinned ends in one block more; neither must change what
 *      the field covers. Only a block made of nothing but the signcrypt
 *      fields is left out; anything else between the markers, between two
 *      blocks or after the last one is content, and is covered;
 *   3. then less every `installed_hash:` line of the leading `---`
 *      frontmatter of what is left (a value cannot cover itself).
 *
 * The reader works on that same text: the frontmatter, the field's lines and
 * the value are the ones found after steps 1 and 2, by the one function that
 * the hash cuts with (`canonical`).
 *
 * Nothing else is normalized: line endings, whitespace and every other field
 * are covered as they are, and so are the bytes on each side of a pin. A
 * block goes with the `---` line its writer puts above it and the white space
 * after it, and with nothing else.
 *
 * This file is what the scan runs on a skill file, whose text is its
 * author's. So it does string work only: it loads no YAML, calls no parser
 * and imports nothing from src/nanomind-core/. The frontmatter is found by one
 * forward search from the start of the file, its lines are walked once, and
 * the one pattern here is run on a value already known to have the length of
 * a digest. No text makes a reading throw, and each reading takes time in
 * proportion to the file's length. What a write needs to know of a file (the
 * YAML it loads to, its declared purpose) is asked in the write's own file,
 * by `fix-all --with-aim` alone.
 */
import { sha256Hex, stripExactSigncryptBlock } from './signcrypt-block';
import { exactGuardPinSpans } from '../hardening/guard-pin';

const OPEN = '---\n';
const CLOSE = '\n---';
const FIELD = 'installed_hash:';
const VALUE = /^sha256:([0-9a-f]{64})$/;
const VALUE_LENGTH = 'sha256:'.length + 64;

/** Each state is read on the text the hash is taken over, and on its frontmatter. */
export type InstalledHashState =
  /** No `installed_hash:` line in the frontmatter (or no frontmatter). */
  | 'missing'
  /** More than one `installed_hash:` line: two readings of one file; take neither. */
  | 'duplicate'
  /** The value is not `sha256:` and 64 lowercase hex digits. */
  | 'malformed'
  /** A well-formed value that is not the hash of the file's canonical bytes. */
  | 'mismatch'
  | 'match';

type Span = [number, number];

/**
 * Where the text between the leading `---` line and the next `\n---` stands,
 * as `[start, end)`: the frontmatter the SUPPLY-* checks read with
 * `/^---\n([\s\S]*?)\n---/`, found by one search.
 */
export function frontmatterSpan(content: string): Span | undefined {
  if (!content.startsWith(OPEN)) return undefined;
  const close = content.indexOf(CLOSE, OPEN.length);
  return close === -1 ? undefined : [OPEN.length, close];
}

/**
 * The `installed_hash:` lines of the frontmatter at `[from, to)`: each line
 * without its line break (`lines`), and each run of them with one line break
 * beside it (`cuts`), so that what is left reads as the other lines joined as
 * they were.
 */
function fieldLines(content: string, [from, to]: Span): { lines: Span[]; cuts: Span[] } {
  const lines: Span[] = [];
  const cuts: Span[] = [];
  let run = -1;
  let at = from;
  for (;;) {
    const lineBreak = content.indexOf('\n', at);
    const end = lineBreak === -1 || lineBreak > to ? to : lineBreak;
    if (end - at >= FIELD.length && content.startsWith(FIELD, at)) {
      lines.push([at, end]);
      if (run === -1) run = at;
    } else if (run !== -1) {
      cuts.push([run, at]);
      run = -1;
    }
    if (end >= to) break;
    at = end + 1;
  }
  if (run !== -1) cuts.push([run > from ? run - 1 : run, to]);
  return { lines, cuts };
}

/** `text` with every span left out. */
function without(text: string, spans: Span[]): string {
  const parts: string[] = [];
  let at = 0;
  for (const [start, end] of [...spans].sort((a, b) => a[0] - b[0])) {
    if (start > at) parts.push(text.slice(at, start));
    at = Math.max(at, end);
  }
  parts.push(text.slice(at));
  return parts.join('');
}

/**
 * The one text the field is read on and hashed over: the file less its exact
 * pins, then less every signcrypt block at its end (steps 1 and 2 at the head
 * of this file), with the `installed_hash:` lines of that text's frontmatter.
 * The reader counts those lines and takes the value from them, and the hash
 * cuts the same ones; nothing about the field is looked for in the file as
 * it stands.
 */
function canonical(content: string): { text: string; lines: Span[]; cuts: Span[] } {
  let text = without(content, exactGuardPinSpans(content));
  for (let next = stripExactSigncryptBlock(text); next !== text; next = stripExactSigncryptBlock(text)) text = next;
  const fm = frontmatterSpan(text);
  return { text, ...(fm ? fieldLines(text, fm) : { lines: [], cuts: [] }) };
}

/**
 * The sha256, in hex, of the text `installed_hash` covers: the pin out first,
 * then each signcrypt block at the end, then the field's own lines (see the
 * head of this file). The one function that hashes for the field.
 */
export function computeInstalledHash(content: string): string {
  const { text, cuts } = canonical(content);
  return sha256Hex(without(text, cuts));
}

/** The state of the field, read on the text the hash is taken over. */
export function readInstalledHash(content: string): InstalledHashState {
  const { text, lines } = canonical(content);
  if (lines.length === 0) return 'missing';
  if (lines.length > 1) return 'duplicate';
  const value = text.slice(lines[0][0] + FIELD.length, lines[0][1]).trim();
  const digest = value.length === VALUE_LENGTH ? VALUE.exec(value) : null;
  if (!digest) return 'malformed';
  return digest[1] === computeInstalledHash(content) ? 'match' : 'mismatch';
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
  }
}

/**
 * The guidance of the SUPPLY-004 finding, whatever the state: what the value
 * is, and what a missing one and one that does not hold each mean.
 */
export const INSTALLED_HASH_GUIDANCE =
  'installed_hash is the sha256 of the skill file as UTF-8 text, frontmatter included, without an opena2a-guard pin, without the signcrypt blocks at the end of the file (the signature is a block at the end of the file) and without its own line. A skill with no installed_hash has nothing to compare its content with, so a change to it cannot be detected; a value that is not that hash means the skill changed after the value was written, or the value was never the hash of this file.';

export const REWRITE_INSTALLED_HASH =
  'Review the skill for changes made since its installed_hash was written, then delete the installed_hash line and run hackmyagent fix-all --with-aim to write it again.';

export const WRITE_INSTALLED_HASH =
  'hackmyagent fix-all --with-aim — signs skills, heartbeats, and agent DNA with AIM keys so tamper detection works on every scan.';

/**
 * What clears SUPPLY-004 on a file in this state. The state alone decides:
 * the scan does not ask whether the command would write into the file. The
 * command says that itself when it is run: it names each skill it leaves as
 * it is, with what to change by hand first.
 */
export function installedHashFix(state: InstalledHashState): string {
  return state === 'missing' || state === 'match' ? WRITE_INSTALLED_HASH : REWRITE_INSTALLED_HASH;
}
