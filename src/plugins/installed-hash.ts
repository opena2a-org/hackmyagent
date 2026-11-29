/**
 * The `installed_hash` skill frontmatter field: its one writer and its one
 * reader.
 *
 * SUPPLY-004 in the static scanner reads the field here, and
 * `fix-all --with-aim` writes it here, so the two agree on the bytes the value
 * covers. The value is `sha256:<64 lowercase hex>`, the sha256 of the file's
 * canonical bytes:
 *
 *   1. the file as UTF-8 text, with a trailing signcrypt block removed exactly
 *      as `stripSigncryptBlock` removes it (the block is written after the
 *      field, and signing must not change what the field covers);
 *   2. with every `installed_hash:` line of the leading `---` frontmatter
 *      removed (a value cannot cover itself).
 *
 * Nothing else is normalized: line endings, whitespace and every other field
 * are covered as they are.
 */
import { sha256Hex, stripSigncryptBlock } from './signcrypt-block';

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
  | 'match';

export interface InstalledHashVerdict {
  state: InstalledHashState;
  /** The hash of the canonical bytes, hex. */
  expected: string;
}

/** The bytes `installed_hash` covers, as text. */
export function installedHashCanonical(content: string): string {
  const body = stripSigncryptBlock(content);
  const fm = FRONTMATTER.exec(body);
  if (!fm) return body;
  const lines = fm[1].split('\n').filter((line) => !FIELD_LINE.test(line));
  return `---\n${lines.join('\n')}\n---${body.slice(fm[0].length)}`;
}

export function computeInstalledHash(content: string): string {
  return sha256Hex(installedHashCanonical(content));
}

export function readInstalledHash(content: string): InstalledHashVerdict {
  const expected = computeInstalledHash(content);
  const fm = FRONTMATTER.exec(content);
  const fields = fm ? fm[1].split('\n').filter((line) => FIELD_LINE.test(line)) : [];
  if (fields.length === 0) return { state: 'missing', expected };
  if (fields.length > 1) return { state: 'duplicate', expected };
  const value = VALUE.exec(fields[0].slice('installed_hash:'.length).trim());
  if (!value) return { state: 'malformed', expected };
  return { state: value[1] === expected ? 'match' : 'mismatch', expected };
}

/**
 * The content with one `installed_hash` field set over it, as the last line of
 * its frontmatter. A file with no frontmatter gets one holding only the field.
 * A trailing signcrypt block is dropped: the field changes the bytes the block
 * covers, so the caller signs the result again.
 */
export function withInstalledHash(content: string): string {
  const body = stripSigncryptBlock(content);
  const fm = FRONTMATTER.exec(body);
  const kept = fm ? fm[1].split('\n').filter((line) => !FIELD_LINE.test(line)) : [];
  const before = `---\n${kept.map((line) => `${line}\n`).join('')}installed_hash: sha256:`;
  const after = fm ? `\n---${body.slice(fm[0].length)}` : `\n---\n${body}`;
  // The field's own line is not covered, so any value gives the same hash.
  const hash = computeInstalledHash(`${before}${after}`);
  return `${before}${hash}${after}`;
}

/** One clause for a finding message: why SUPPLY-004 did not pass. */
export function describeInstalledHash(state: Exclude<InstalledHashState, 'match'>): string {
  switch (state) {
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
