/**
 * An ASCII-armored PGP private key in an `.asc` or YAML file.
 *
 * The armor header decides on its own. Nothing else in the file is consulted:
 * not the words around the header, not the body under it, not how the body is
 * wrapped, not whether the END line is there. The scanned tree writes all of
 * those, so none of them may decide whether the key is reported.
 */

import { CREDENTIAL_SHAPES, shapeAlternation } from '../types/credential-format';

/** The files read for an armor header, by extension in any letter case. */
const ARMOR_CANDIDATE_NAME = /\.(?:asc|ya?ml)$/i;

export function isArmorCandidateName(name: string): boolean {
  return ARMOR_CANDIDATE_NAME.test(name);
}

/**
 * How far into one file the header is looked for. The file is read in chunks,
 * so this bounds time and not memory. A file that goes on past it with no
 * header found is reported as not fully read, never as holding no key.
 */
export const MAX_ARMOR_SCAN_BYTES = 1024 * 1024 * 1024;

const CHUNK_BYTES = 1024 * 1024;

const PGP_SHAPE = CREDENTIAL_SHAPES.find((s) => s.id === 'pgp-private-key');
if (PGP_SHAPE === undefined) {
  throw new Error('armored-private-key: pgp-private-key is missing from CREDENTIAL_SHAPES');
}
// The shape's source is fixed text with no regex metacharacter, so it is its
// own search string; `armored-private-key.test.ts` holds it to that.
const PGP_HEADER = shapeAlternation(PGP_SHAPE);

/**
 * The header as single-byte text (ASCII, UTF-8) and as UTF-16, which a shell
 * redirect writes on Windows. The UTF-16 bytes stop before the last zero byte,
 * so one needle is found in either byte order.
 */
const PGP_HEADER_NEEDLES: readonly Buffer[] = [
  Buffer.from(PGP_HEADER, 'latin1'),
  Buffer.from(PGP_HEADER, 'utf16le').subarray(0, PGP_HEADER.length * 2 - 1),
];
const OVERLAP_BYTES = Math.max(...PGP_HEADER_NEEDLES.map((n) => n.length)) - 1;

/** The one call made on the open file; the caller opens it through the tracked namespace. */
export interface ArmorSource {
  read(into: Buffer, offset: number, length: number, position: number): Promise<{ bytesRead: number }>;
}

export type ArmorScan =
  /** The first header, with its 1-based line. */
  | { kind: 'found'; line: number }
  /** Read to the end; no header. */
  | { kind: 'absent' }
  /** `maxBytes` were read with no header, and the file goes on. */
  | { kind: 'incomplete' };

function countNewlines(buf: Buffer): number {
  let count = 0;
  for (let at = buf.indexOf(10); at !== -1; at = buf.indexOf(10, at + 1)) count++;
  return count;
}

/** Look for the first PGP private-key armor header in an open file. */
export async function scanForPgpPrivateKey(
  file: ArmorSource,
  maxBytes: number = MAX_ARMOR_SCAN_BYTES,
): Promise<ArmorScan> {
  // The tail of each chunk is carried in front of the next, so a header that
  // straddles two reads is seen whole.
  const buf = Buffer.alloc(OVERLAP_BYTES + CHUNK_BYTES);
  let carried = 0;
  let position = 0;
  let linesBefore = 0;
  for (;;) {
    // One byte past the bound tells a file that ends there from one that goes on.
    const want = Math.min(CHUNK_BYTES, maxBytes + 1 - position);
    if (want <= 0) return { kind: 'incomplete' };
    const { bytesRead } = await file.read(buf, carried, want, position);
    if (bytesRead === 0) return { kind: 'absent' };
    position += bytesRead;
    const held = buf.subarray(0, carried + bytesRead);
    const hits = PGP_HEADER_NEEDLES.map((n) => held.indexOf(n)).filter((at) => at !== -1);
    if (hits.length > 0) {
      return { kind: 'found', line: linesBefore + countNewlines(held.subarray(0, Math.min(...hits))) + 1 };
    }
    const keep = Math.min(OVERLAP_BYTES, held.length);
    linesBefore += countNewlines(held.subarray(0, held.length - keep));
    held.copyWithin(0, held.length - keep);
    carried = keep;
  }
}
