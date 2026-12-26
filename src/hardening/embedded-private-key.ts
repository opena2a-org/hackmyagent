/**
 * A private key written as a VALUE inside a JSON document (#577).
 *
 * CRED-002 found a key written as a `.key` / `.pem` file and nothing else, so
 * the same key serialised into a JSON config was invisible: an Ed25519 signing
 * identity (`{"publicKey": "...", "secretKey": "<base64>"}`) scored 98/100 with
 * no credential finding. The file is `.json`, so the key-file branch never
 * looks at it, and the base64 value has no vendor prefix and carries `+` / `/`
 * / `=`, so the high-entropy credential patterns do not match it either.
 *
 * Both halves of the gate must hold, so a field that merely sounds secret is
 * not a key:
 *   - the field NAME denotes a private key: `privateKey`, `secretKey`, and
 *     their snake / kebab / any-case spellings;
 *   - the VALUE is raw key material: exactly 32 or 64 bytes written as base64
 *     (standard or url-safe, padded or not) or hex (optionally `0x`-prefixed).
 *     32 bytes is an Ed25519 / X25519 seed or a secp256k1 scalar; 64 is the
 *     seed-plus-public-key form that NaCl-family libraries call `secretKey`.
 *     A decoded value with fewer than `MIN_DISTINCT_BYTES` distinct bytes is
 *     a placeholder (`0x000…0`, a repeated pattern), not a key;
 *   - or the VALUE holds a PEM private key: at least one armored block whose
 *     opening label contains `PRIVATE KEY` and whose body carries
 *     `MIN_PEM_BODY_CHARS` or more base64 characters, line breaks not counted
 *     whether real or written as the two characters `\n`. This is the form a
 *     service-account file and an identity file written from a PEM export
 *     hold. Every block in the value is examined, so a short or placeholder
 *     block before or after a real one does not decide the answer; a value
 *     whose blocks are all placeholders, public keys or certificates is not a
 *     key. The read is one forward pass over the value, which is itself no
 *     longer than the caller's cap on the file.
 *
 * The file is identified by content, never by name, so the same detection
 * covers every tool that serialises a keypair to JSON.
 */

import { CREDENTIAL_SHAPES } from '../types/credential-format';

const PRIVATE_KEY_FIELD_NAMES = new Set(['privatekey', 'secretkey']);
const KEY_BYTE_LENGTHS = new Set([32, 64]);
const MIN_DISTINCT_BYTES = 16;
const MAX_DEPTH = 16;
const MAX_NODES = 10_000;

/** Cheap text pre-filter: no field spelled like a private-key name, no parse. */
export const PRIVATE_KEY_FIELD_HINT = /(?:private|secret)[_-]?key/i;

function isPrivateKeyFieldName(name: string): boolean {
  return PRIVATE_KEY_FIELD_NAMES.has(name.replace(/[_-]/g, '').toLowerCase());
}

function decodeKeyBytes(value: string): Buffer | null {
  const hex = value.replace(/^0x/i, '');
  if (/^[0-9a-fA-F]+$/.test(hex) && (hex.length === 64 || hex.length === 128)) {
    return Buffer.from(hex, 'hex');
  }
  const m = /^([A-Za-z0-9+/_-]+)(={0,2})$/.exec(value);
  if (!m) return null;
  const body = m[1];
  // Accept only the canonical length for each size, so a near-miss string
  // that a lenient decoder would truncate to 32 bytes does not count.
  for (const bytes of KEY_BYTE_LENGTHS) {
    const unpadded = Math.ceil((bytes * 4) / 3);
    const padded = Math.ceil(bytes / 3) * 4;
    if (body.length === unpadded && (m[2] === '' || body.length + m[2].length === padded)) {
      const decoded = Buffer.from(body.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
      return decoded.length === bytes ? decoded : null;
    }
  }
  return null;
}

// The PEM armor marker that opens a block, taken from the registry of
// credential shapes rather than written here a second time. This module reads
// every label that contains `PRIVATE KEY`, so it takes the bare marker from the
// registry entry's guard token and reads the label itself.
const PEM_OPEN_MARKER =
  CREDENTIAL_SHAPES.find((s) => s.id === 'pem-private-key')?.guards[0] ?? '';
if (!PEM_OPEN_MARKER) {
  // Fail at load: without the marker no PEM key in a JSON field would ever be
  // reported, and nothing would say so.
  throw new Error('embedded-private-key: pem-private-key guard token missing from CREDENTIAL_SHAPES');
}
const PEM_DASHES = '-----';
const PEM_PRIVATE_LABEL = 'PRIVATE KEY';
/** A body shorter than this is a placeholder or an example, not a key. */
const MIN_PEM_BODY_CHARS = 40;

function isBase64Char(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) // 0-9
    || (code >= 0x41 && code <= 0x5a) // A-Z
    || (code >= 0x61 && code <= 0x7a) // a-z
    || code === 0x2b // +
    || code === 0x2f // /
    || code === 0x3d // =
  );
}

/**
 * True when `value` holds at least one PEM block that is a private key by the
 * rule in the header comment.
 *
 * One forward pass. A block opens at the marker; its label runs to the next
 * five dashes on the same line; its body runs from the end of that run of
 * dashes to the next five dashes (its own closing line, the next block, or
 * the end of the value). The search for the next block resumes at the dashes
 * that ended the label or the body, never after them, because those dashes
 * can themselves open the next block. So every opening marker in the value is
 * visited in order, and each character is read a constant number of times.
 */
function holdsPemPrivateKey(value: string): boolean {
  let from = 0;
  for (;;) {
    const open = value.indexOf(PEM_OPEN_MARKER, from);
    if (open < 0) return false;
    const labelStart = open + PEM_OPEN_MARKER.length;
    const labelEnd = value.indexOf(PEM_DASHES, labelStart);
    if (labelEnd < 0) return false;
    from = labelEnd;
    const label = value.slice(labelStart, labelEnd);
    // A label sits on the header line: text that runs over a line break, real
    // or written, before the next dashes is not one.
    if (!label.includes(PEM_PRIVATE_LABEL) || /[\r\n\\]/.test(label)) continue;
    let at = labelEnd;
    while (at < value.length && value.charCodeAt(at) === 0x2d) at++;
    // The run of dashes ends in the next block's opening marker: this block
    // has no body, and the next one is read from its own marker.
    if (value.startsWith(PEM_OPEN_MARKER, at - PEM_DASHES.length)) {
      from = at - PEM_DASHES.length;
      continue;
    }
    let bodyChars = 0;
    while (at < value.length) {
      const code = value.charCodeAt(at);
      if (code === 0x2d && value.startsWith(PEM_DASHES, at)) break;
      if (code === 0x5c) {
        // A line break written as two characters, `\n` or `\r`: skipped whole,
        // so its letter is not counted as a base64 character.
        const next = value.charCodeAt(at + 1);
        if (next === 0x6e || next === 0x72) {
          at += 2;
          continue;
        }
      } else if (isBase64Char(code) && ++bodyChars >= MIN_PEM_BODY_CHARS) {
        return true;
      }
      at++;
    }
    from = at;
  }
}

/** True when a JSON string value is private-key material by the rules above. */
export function isPrivateKeyValue(value: string): boolean {
  const bytes = decodeKeyBytes(value.trim());
  if (bytes) return new Set(bytes).size >= MIN_DISTINCT_BYTES;
  return holdsPemPrivateKey(value);
}

/**
 * The names of the fields in a JSON document that hold a private key, at any
 * depth, deduplicated in document order. Empty for text that does not parse
 * and for a document with none. Only the field name is returned, never the
 * path to it: a name that passed the gate is letters, `_` and `-`, while a
 * parent key is arbitrary text from the scanned file. The walk is bounded in
 * depth and node count so a hostile document cannot stall the scan.
 */
export function privateKeyFieldsInJson(text: string): string[] {
  const found = new Set<string>();
  walkPrivateKeyFields(text, (key) => {
    found.add(key);
    return false;
  });
  return [...found];
}

/**
 * The first field, in the parser's key order, that holds a private key by the
 * same gate: the path to it and its value, for CRED-002 to cite the line the
 * value sits on (`lineOfJsonValue`, which re-checks the value). The path is
 * for locating the value in the same text and never for display: a parent
 * key is arbitrary text from the scanned file.
 */
export function firstPrivateKeyField(text: string): { path: Array<string | number>; value: string } | undefined {
  let first: { path: Array<string | number>; value: string } | undefined;
  walkPrivateKeyFields(text, (_key, value, path) => {
    first = { path, value };
    return true;
  });
  return first;
}

/**
 * Calls `onField` for each field holding a private key, until it returns true.
 * Bounded in depth and node count so a hostile document cannot stall the scan.
 */
function walkPrivateKeyFields(
  text: string,
  onField: (key: string, value: string, path: Array<string | number>) => boolean,
): void {
  if (!PRIVATE_KEY_FIELD_HINT.test(text)) return;
  let root: unknown;
  try {
    root = JSON.parse(text.replace(/^\uFEFF/, ''));
  } catch {
    return;
  }
  let nodes = 0;
  let done = false;
  const visit = (node: unknown, depth: number, at: Array<string | number>): void => {
    if (done || ++nodes > MAX_NODES || depth > MAX_DEPTH) return;
    if (Array.isArray(node)) {
      node.forEach((item, i) => visit(item, depth + 1, [...at, i]));
      return;
    }
    if (node === null || typeof node !== 'object') return;
    for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
      if (done) return;
      if (typeof value === 'string') {
        if (isPrivateKeyFieldName(key) && isPrivateKeyValue(value)) done = onField(key, value, [...at, key]);
      } else {
        visit(value, depth + 1, [...at, key]);
      }
    }
  };
  visit(root, 0, []);
}
