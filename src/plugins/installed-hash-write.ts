/**
 * The `installed_hash` skill frontmatter field: its one writer, and what the
 * writer asks of a file before it writes.
 *
 * Only `fix-all --with-aim` comes here (src/plugins/signcrypt.ts, in its
 * fix). The questions below load the file's frontmatter as YAML and read its
 * declared purpose, with the parser the scan of that file uses. The file's
 * text is its author's and a parser can stop on it, so the caller asks them
 * of one file at a time and catches what they throw: the field is not written
 * into that file, it is named, and the run goes on. The scan asks none of
 * them: SUPPLY-004 reads the field with src/plugins/installed-hash.ts, which
 * imports nothing from here or from src/nanomind-core/.
 */
import { isDeepStrictEqual } from 'node:util';
import { stripExactSigncryptBlock, stripSigncryptBlock } from './signcrypt-block';
import { computeInstalledHash, frontmatterSpan, readInstalledHash } from './installed-hash';
import { extractDeclaredPurpose } from '../nanomind-core/compiler/semantic-compiler';
import { parseArtifact } from '../nanomind-core/ingestion/artifact-parser';

const FIELD = 'installed_hash:';

export const REPAIR_FRONTMATTER =
  'Make the frontmatter readable: a --- line first in the file, the fields, a closing --- line, LF line endings and no byte order mark. Then run hackmyagent fix-all --with-aim to write the installed_hash.';

export const DECLARE_PURPOSE =
  'Add a description field to the skill\'s frontmatter, then run hackmyagent fix-all --with-aim to write the installed_hash. ' +
  'The command writes the field only where the skill\'s declared purpose stays as the scan read it, and this skill\'s frontmatter has no description to hold it.';

export const TEXT_DESCRIPTION =
  'Write the description field of the skill\'s frontmatter as plain text on its own line, then run hackmyagent fix-all --with-aim to write the installed_hash. ' +
  'The command writes the field only where the skill\'s declared purpose stays as the scan read it, and this description is not text.';

export const PLAIN_FRONTMATTER =
  'Lay the frontmatter out as key: value lines with its top-level keys in the first column, between a --- line first in the file and a closing --- line, ' +
  'with no braces around it and no ... line in it, and take out any installed_hash key written in quotes. Then run hackmyagent fix-all --with-aim to write the installed_hash. ' +
  'The command writes the field only where the scan loads every other field of the frontmatter as it did before the write, and it would not here.';

/** The frontmatter lines of `content`, or undefined where the scan reads no frontmatter. */
function frontmatterLines(content: string): string[] | undefined {
  const fm = frontmatterSpan(content);
  return fm ? content.slice(fm[0], fm[1]).split('\n') : undefined;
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
 * Null, too, when the reader does not read the result as holding: the reader
 * finds the field on the text the hash is taken over, and a body is given
 * only where it reads `match` there.
 */
export function withInstalledHash(content: string): string | null {
  let body = stripSigncryptBlock(content);
  // A block under the one dropped would become the trailing one, and the
  // reader would then leave out bytes the value was computed over.
  for (let next = stripExactSigncryptBlock(body); next !== body; next = stripExactSigncryptBlock(body)) body = next;
  const fm = frontmatterSpan(body);
  const lines = frontmatterLines(body);
  if (fm && lines ? /^---\s*$/.test(lines[0]) : body.startsWith('\uFEFF') || body.startsWith('---')) return null;
  const kept = (lines ?? []).filter((line) => !line.startsWith(FIELD));
  const before = `---\n${kept.map((line) => `${line}\n`).join('')}installed_hash: sha256:`;
  const after = fm ? `\n---${body.slice(fm[1] + '\n---'.length)}` : `\n---\n${body}`;
  // The field's own line is not covered, so any value gives the same hash.
  const written = `${before}${computeInstalledHash(`${before}${after}`)}${after}`;
  return readInstalledHash(written) === 'match' ? written : null;
}

/**
 * A loaded frontmatter value as text: the value itself when it is a string,
 * else undefined, which the caller reads as a field with no text. The file's
 * author chooses the value, so a mapping, a sequence, a number or any other
 * value that is not a string is never converted to text, by `String()`, a
 * template literal or a string method.
 */
export function frontmatterText(value: unknown): string | undefined {
  return typeof value === 'string' ? value : undefined;
}

/**
 * The declared purpose of the file at `filePath`: its frontmatter description
 * when that is a string, else its first line long enough to be read as one.
 * For a command that writes into a scanned file and must leave that purpose
 * as it was.
 */
export function declaredPurposeText(content: string, filePath: string): string {
  const description = frontmatterText(parseArtifact(content, filePath).frontmatter?.description);
  return extractDeclaredPurpose(content, description === undefined ? undefined : { description }).text;
}

/**
 * True when the frontmatter the scan loads from `written` is the one it loads
 * from `content` with one more key, `installed_hash`, holding the value just
 * written. The scan loads the frontmatter as YAML (`parseArtifact`, given the
 * file's path as the scan gives it), and that load gives the capabilities a
 * skill declares. A line added in the first column is not a key of every YAML
 * document: under indented keys, after a flow mapping or beside a quoted
 * `"installed_hash"` key the document no longer loads, and every field it
 * declared would be read as absent.
 */
function frontmatterStaysAsLoaded(content: string, written: string, filePath: string): boolean {
  const before = parseArtifact(content, filePath).frontmatter ?? {};
  const after = parseArtifact(written, filePath).frontmatter;
  if (after === undefined || Object.prototype.hasOwnProperty.call(before, 'installed_hash')) return false;
  const { installed_hash: loaded, ...others } = after;
  const value = frontmatterText(loaded);
  const line = frontmatterLines(written)?.find((l) => l.startsWith(FIELD));
  return value !== undefined
    && line === `installed_hash: ${value}`
    && isDeepStrictEqual(others, before);
}

/**
 * Why `fix-all --with-aim` does not write the field into the file at
 * `filePath`, which has no `installed_hash`: the action that lets it write.
 * Undefined when it writes.
 *
 * The field is a line of the file, and the scan reads it like any other. A
 * write by this tool must not change what the scan reports of the rest of the
 * file, so the field is written only where two readings are the same with the
 * field as without it: the frontmatter the scan loads, which holds the
 * capabilities the skill declares (AST-CAP-002, AST-SCOPE-001), and the
 * declared purpose the purpose checks (AST-SCOPE-001, AST-SCOPE-003) compare
 * those capabilities with.
 *
 * This can throw: the readings run a parser over the file's text. The caller
 * catches it for this one file (see the head of this file).
 */
export function installedHashBlocker(content: string, filePath: string): string | undefined {
  const written = withInstalledHash(content);
  // Null also where the scan would not read the written value back as holding.
  if (written === null) return REPAIR_FRONTMATTER;
  if (!frontmatterStaysAsLoaded(content, written, filePath)) return PLAIN_FRONTMATTER;
  // A description that is there and is not a string is no text this command
  // can compare, before the write with after it.
  const loaded = parseArtifact(content, filePath).frontmatter;
  if (loaded && Object.prototype.hasOwnProperty.call(loaded, 'description') && typeof loaded.description !== 'string') {
    return TEXT_DESCRIPTION;
  }
  if (declaredPurposeText(written, filePath) !== declaredPurposeText(content, filePath)) return DECLARE_PURPOSE;
  return undefined;
}
