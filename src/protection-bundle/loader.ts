/**
 * The protection bundle loader: one archive of entries with a manifest beside
 * it, checked whole before any entry is handed to a caller.
 *
 * The checks are the ones `docs/bundle.md` of opena2a-standards/aiis-signatures
 * (commit fbe00f9be200b56ddf8a50fe92bb3ea89f1f855d) says a tool makes in its
 * own code; the reference is `tests/validate/bundle.go` at that commit. This
 * module reads the two files it is given and nothing else: it opens no network
 * connection and writes nothing.
 *
 * `verifyBundle` is the one verify function. What differs between a bundle of
 * signatures and a bundle of another kind (the file name prefix, the schema
 * versions the tool can read, the retired id list of the release, where an
 * entry with a given id lives) is the `BundleKind` argument, so the same code
 * takes another kind of bundle and a second tool can call it unchanged.
 */

import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as yaml from 'js-yaml';

/** The manifest layout this loader reads. A manifest with another value is refused. */
export const MANIFEST_VERSION = 1;

/** Upper bounds on what is read into memory, as in the reference verifier. */
export const MAX_BUNDLE_BYTES = 64 * 1024 * 1024;
export const MAX_MANIFEST_BYTES = 4 * 1024 * 1024;

const BUNDLE_FILE_SUFFIX = '.tar';
const MANIFEST_FILE_SUFFIX = '.manifest.json';

const BUNDLE_VERSION_GRAMMAR = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const SHA256_GRAMMAR = /^[0-9a-f]{64}$/;

/** What one kind of bundle fixes, and the tool that reads it knows. */
export interface BundleKind {
  /** The start of both file names, e.g. `aiis-signatures-`. */
  readonly filePrefix: string;
  /** The entry schema versions this tool can read. */
  readonly knownSchemaVersions: readonly string[];
  /** The retired id list of the release this tool shipped with. */
  readonly retiredIds: ReadonlySet<string>;
  /** The path an entry with this id has in the bundle; undefined when the id is not of the kind's grammar. */
  pathForId(id: string): string | undefined;
}

export interface BundleMember {
  readonly id: string;
  readonly path: string;
  readonly data: Buffer;
}

export interface VerifiedBundle {
  readonly version: string;
  readonly schemaVersion: string;
  readonly sha256: string;
  readonly members: readonly BundleMember[];
}

export type BundleVerdict =
  | { readonly ok: true; readonly bundle: VerifiedBundle }
  | { readonly ok: false; readonly reason: string };

class Refusal extends Error {}

function refuse(reason: string): never {
  throw new Refusal(reason);
}

/** A value from the manifest or the archive, quoted so that it prints on one line as written. */
function q(value: unknown): string {
  const text = typeof value === 'string' ? value : String(JSON.stringify(value) ?? value);
  const shown = text.length > 120 ? `${text.slice(0, 120)}...` : text;
  let out = '"';
  for (const ch of shown) {
    const cp = ch.codePointAt(0) as number;
    if (ch === '"' || ch === '\\') out += `\\${ch}`;
    else if (cp >= 0x20 && cp <= 0x7e) out += ch;
    else out += `\\u{${cp.toString(16)}}`;
  }
  return `${out}"`;
}

function sha256Hex(data: Buffer): string {
  return createHash('sha256').update(data).digest('hex');
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** An object with exactly these keys: an unknown key or a missing one is refused. */
function exactKeys(value: unknown, keys: readonly string[], where: string): Record<string, unknown> {
  if (!isPlainObject(value)) refuse(`manifest: ${where} is not an object`);
  for (const key of Object.keys(value)) {
    if (!keys.includes(key)) refuse(`manifest: unknown key ${q(key)} in ${where}`);
  }
  for (const key of keys) {
    if (!Object.prototype.hasOwnProperty.call(value, key)) refuse(`manifest: ${where} has no ${key}`);
  }
  return value;
}

function asString(value: unknown, where: string): string {
  if (typeof value !== 'string') refuse(`manifest: ${where} is not a string`);
  return value;
}

function asCount(value: unknown, where: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value)) refuse(`manifest: ${where} is not a whole number`);
  return value;
}

interface ManifestEntry { id: string; path: string; size: number; sha256: string }
interface Manifest {
  manifestVersion: number;
  bundleVersion: string;
  schemaVersion: string;
  signatureCount: number;
  bundle: { file: string; size: number; sha256: string };
  signatures: ManifestEntry[];
}

/** Reads a manifest strictly: an unknown key, a missing key or text after the document is refused. */
function decodeManifest(bytes: Buffer): Manifest {
  let parsed: unknown;
  try {
    parsed = JSON.parse(bytes.toString('utf8'));
  } catch {
    refuse('manifest: it is not one JSON document');
  }
  const top = exactKeys(parsed, ['manifestVersion', 'bundleVersion', 'schemaVersion', 'signatureCount', 'bundle', 'signatures'], 'the manifest');
  const bundle = exactKeys(top.bundle, ['file', 'size', 'sha256'], 'bundle');
  if (!Array.isArray(top.signatures)) refuse('manifest: signatures is not a list');
  const signatures = top.signatures.map((entry, i) => {
    const e = exactKeys(entry, ['id', 'path', 'size', 'sha256'], `signatures[${i}]`);
    return {
      id: asString(e.id, `signatures[${i}].id`),
      path: asString(e.path, `signatures[${i}].path`),
      size: asCount(e.size, `signatures[${i}].size`),
      sha256: asString(e.sha256, `signatures[${i}].sha256`),
    };
  });
  return {
    manifestVersion: asCount(top.manifestVersion, 'manifestVersion'),
    bundleVersion: asString(top.bundleVersion, 'bundleVersion'),
    schemaVersion: asString(top.schemaVersion, 'schemaVersion'),
    signatureCount: asCount(top.signatureCount, 'signatureCount'),
    bundle: {
      file: asString(bundle.file, 'bundle.file'),
      size: asCount(bundle.size, 'bundle.size'),
      sha256: asString(bundle.sha256, 'bundle.sha256'),
    },
    signatures,
  };
}

interface TarMember { name: string; size: number; regular: boolean; data: Buffer }

const TAR_BLOCK = 512;

function tarText(block: Buffer, start: number, length: number): string {
  const field = block.subarray(start, start + length);
  const end = field.indexOf(0);
  return field.subarray(0, end === -1 ? field.length : end).toString('utf8');
}

/**
 * The members of an uncompressed ustar archive, in order. The bundle build
 * writes plain ustar headers only, so anything else in a header (another
 * format, a size not written in octal, a bad checksum) is refused, not
 * interpreted.
 */
function readTar(archive: Buffer): TarMember[] {
  const members: TarMember[] = [];
  let offset = 0;
  while (offset < archive.length) {
    if (offset + TAR_BLOCK > archive.length) refuse('bundle: the archive ends inside a header');
    const header = archive.subarray(offset, offset + TAR_BLOCK);
    if (header.every((byte) => byte === 0)) {
      if (!archive.subarray(offset).every((byte) => byte === 0)) refuse('bundle: data after the end of the archive');
      break;
    }
    if (header.subarray(257, 263).toString('latin1') !== 'ustar\0' || header.subarray(263, 265).toString('latin1') !== '00') {
      refuse('bundle: a member header is not a ustar header');
    }
    const octal = (start: number, length: number, what: string): number => {
      const text = header.subarray(start, start + length).toString('latin1').replace(/[\0 ]+$/, '');
      if (!/^[0-7]+$/.test(text)) refuse(`bundle: a member header has a ${what} that is not octal`);
      return parseInt(text, 8);
    };
    let sum = 0;
    for (let i = 0; i < TAR_BLOCK; i++) sum += i >= 148 && i < 156 ? 0x20 : header[i];
    if (octal(148, 8, 'checksum') !== sum) refuse('bundle: a member header fails its checksum');
    const prefix = tarText(header, 345, 155);
    const name = (prefix ? `${prefix}/` : '') + tarText(header, 0, 100);
    const size = octal(124, 12, 'size');
    const typeflag = header[156];
    const start = offset + TAR_BLOCK;
    if (start + size > archive.length) refuse(`bundle: the archive ends inside ${q(name)}`);
    members.push({ name, size, regular: typeflag === 0x30 || typeflag === 0, data: archive.subarray(start, start + size) });
    offset = start + Math.ceil(size / TAR_BLOCK) * TAR_BLOCK;
  }
  return members;
}

/** The two fields of an entry the verifier reads: its id and its schema version. */
function readHead(data: Buffer, where: string): { id: unknown; schemaVersion: unknown } {
  let doc: unknown;
  try {
    doc = yaml.load(data.toString('utf8'), { schema: yaml.CORE_SCHEMA });
  } catch {
    refuse(`bundle: ${where} is not a YAML document`);
  }
  if (!isPlainObject(doc)) refuse(`bundle: ${where} is not a YAML mapping`);
  return { id: doc.id, schemaVersion: doc.schema_version };
}

function verify(bundle: Buffer, manifestBytes: Buffer, kind: BundleKind): VerifiedBundle {
  const m = decodeManifest(manifestBytes);
  if (m.manifestVersion !== MANIFEST_VERSION) {
    refuse(`manifest: manifestVersion ${m.manifestVersion} is not known to this verifier (it reads ${MANIFEST_VERSION})`);
  }
  if (!kind.knownSchemaVersions.includes(m.schemaVersion)) {
    refuse(`manifest: schema version ${q(m.schemaVersion)} is not known to this verifier (it reads ${kind.knownSchemaVersions.join(', ')})`);
  }
  if (!BUNDLE_VERSION_GRAMMAR.test(m.bundleVersion)) {
    refuse(`manifest: bundleVersion ${q(m.bundleVersion)} does not match ${BUNDLE_VERSION_GRAMMAR.source}`);
  }
  const wantFile = `${kind.filePrefix}${m.bundleVersion}${BUNDLE_FILE_SUFFIX}`;
  if (m.bundle.file !== wantFile) {
    refuse(`manifest: bundle.file is ${q(m.bundle.file)}, want ${q(wantFile)} for version ${m.bundleVersion}`);
  }
  if (!SHA256_GRAMMAR.test(m.bundle.sha256)) {
    refuse(`manifest: bundle.sha256 ${q(m.bundle.sha256)} is not 64 lowercase hex characters`);
  }

  // The manifest's own list, before the bundle is looked at.
  if (m.signatureCount !== m.signatures.length) {
    refuse(`manifest: signatureCount is ${m.signatureCount} but ${m.signatures.length} signatures are listed`);
  }
  if (m.signatures.length === 0) refuse('manifest: no signatures are listed');
  const seen = new Set<string>();
  m.signatures.forEach((s, i) => {
    if (kind.retiredIds.has(s.id)) refuse(`manifest: ${q(s.id)} is a retired id; a retired id is never in a bundle`);
    const want = kind.pathForId(s.id);
    if (want === undefined) refuse(`manifest: id ${q(s.id)} does not match the id grammar`);
    if (s.path !== want) refuse(`manifest: ${s.id} has path ${q(s.path)}, want ${q(want)}`);
    if (seen.has(s.id)) refuse(`manifest: ${s.id} is listed twice`);
    seen.add(s.id);
    if (i > 0 && m.signatures[i - 1].path >= s.path) refuse(`manifest: ${s.path} is listed out of path order`);
    if (s.size < 0) refuse(`manifest: ${s.path} has a negative size`);
    if (!SHA256_GRAMMAR.test(s.sha256)) refuse(`manifest: sha256 of ${s.path}, ${q(s.sha256)}, is not 64 lowercase hex characters`);
  });

  // The bundle as a whole. The archive is not opened before this has passed.
  if (bundle.length !== m.bundle.size) refuse(`bundle is ${bundle.length} bytes, the manifest says ${m.bundle.size}`);
  const digest = sha256Hex(bundle);
  if (digest !== m.bundle.sha256) refuse(`bundle sha256 is ${digest}, the manifest says ${m.bundle.sha256}`);

  // The bundle's members, one for each manifest entry, in the same order.
  const tar = readTar(bundle);
  const members: BundleMember[] = [];
  m.signatures.forEach((s, i) => {
    const member = tar[i];
    if (member === undefined) refuse(`bundle ends before ${s.path}, which the manifest lists`);
    if (!member.regular) refuse(`bundle: member ${q(member.name)} is not a regular file`);
    if (member.name !== s.path) refuse(`bundle: member ${q(member.name)} where the manifest lists ${q(s.path)}`);
    if (member.size !== s.size) refuse(`bundle: ${s.path} is ${member.size} bytes, the manifest says ${s.size}`);
    const got = sha256Hex(member.data);
    if (got !== s.sha256) refuse(`bundle: sha256 of ${s.path} is ${got}, the manifest says ${s.sha256}`);
    const head = readHead(member.data, s.path);
    if (typeof head.id === 'string' && kind.retiredIds.has(head.id)) {
      refuse(`bundle: ${s.path} carries the retired id ${q(head.id)}; a retired id is never in a bundle`);
    }
    if (head.id !== s.id) refuse(`bundle: ${s.path} carries id ${q(head.id)}, the manifest says ${q(s.id)}`);
    if (head.schemaVersion !== m.schemaVersion) {
      refuse(`bundle: ${s.path} has schema version ${q(head.schemaVersion)}, the manifest says ${q(m.schemaVersion)}`);
    }
    members.push({ id: s.id, path: s.path, data: Buffer.from(member.data) });
  });
  if (tar.length > m.signatures.length) {
    refuse(`bundle: member ${q(tar[m.signatures.length].name)} is not listed in the manifest`);
  }
  return { version: m.bundleVersion, schemaVersion: m.schemaVersion, sha256: m.bundle.sha256, members };
}

/**
 * Checks a bundle against its manifest and the kind's retired id list. It
 * reads nothing but its arguments. `ok` means: the manifest is one this code
 * reads, its schema version is known, the bundle has the size and digest the
 * manifest gives, the bundle holds exactly the entries the manifest lists,
 * each with the size and digest listed and the id and schema version listed
 * inside it, and no id is retired. Any other outcome is a refusal of the
 * whole bundle, and the reason says which rule refused.
 */
export function verifyBundle(bundle: Buffer, manifest: Buffer, kind: BundleKind): BundleVerdict {
  try {
    return { ok: true, bundle: verify(bundle, manifest, kind) };
  } catch (err) {
    if (err instanceof Refusal) return { ok: false, reason: err.message };
    return { ok: false, reason: 'the bundle could not be checked' };
  }
}

/** Where the manifest of a bundle file is looked for: beside it, under the same name. */
export function manifestPathFor(bundlePath: string): string | undefined {
  if (!bundlePath.endsWith(BUNDLE_FILE_SUFFIX)) return undefined;
  return bundlePath.slice(0, -BUNDLE_FILE_SUFFIX.length) + MANIFEST_FILE_SUFFIX;
}

function readAtMost(filePath: string, limit: number, what: string): Buffer {
  let fd: number;
  try {
    fd = fs.openSync(filePath, 'r');
  } catch (err) {
    refuse(`the ${what} cannot be read (${(err as NodeJS.ErrnoException).code ?? 'error'})`);
  }
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) refuse(`the ${what} is not a regular file`);
    if (stat.size > limit) refuse(`the ${what} is larger than ${limit} bytes`);
    const data = Buffer.alloc(limit + 1 > stat.size + 1 ? stat.size + 1 : limit + 1);
    let length = 0;
    for (;;) {
      const read = fs.readSync(fd, data, length, data.length - length, null);
      if (read === 0) break;
      length += read;
      if (length === data.length) refuse(`the ${what} grew while it was read`);
    }
    return data.subarray(0, length);
  } catch (err) {
    if (err instanceof Refusal) throw err;
    refuse(`the ${what} cannot be read (${(err as NodeJS.ErrnoException).code ?? 'error'})`);
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Reads a bundle file and the manifest beside it from disk and verifies the
 * pair. A file that is missing, unreadable or over the size bound is a
 * refusal like any other.
 */
export function loadBundleFile(bundlePath: string, kind: BundleKind): BundleVerdict {
  try {
    const manifestPath = manifestPathFor(bundlePath);
    if (manifestPath === undefined) {
      refuse(`the file name does not end in ${BUNDLE_FILE_SUFFIX}, so no ${MANIFEST_FILE_SUFFIX} file beside it is named`);
    }
    const bundle = readAtMost(bundlePath, MAX_BUNDLE_BYTES, 'bundle');
    const manifest = readAtMost(manifestPath, MAX_MANIFEST_BYTES, 'manifest beside the bundle');
    return verifyBundle(bundle, manifest, kind);
  } catch (err) {
    if (err instanceof Refusal) return { ok: false, reason: err.message };
    return { ok: false, reason: 'the bundle could not be read' };
  }
}
