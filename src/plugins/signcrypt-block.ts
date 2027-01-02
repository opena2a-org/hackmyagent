/**
 * The signcrypt signature block: its one writer and its one verifier.
 *
 * SKILL-001 and HEARTBEAT-003 in the static scanner and the signcrypt plugin's
 * own scan all decide "is this file signed" here, so the three can never
 * disagree. A file is signed only when it ends in a complete block whose
 * `pinned_hash` is the sha256 of the bytes before the block and whose
 * `opena2a_signature` is an Ed25519 signature over that hash and the block's
 * `signed_at` and `expires_at`, verifying under the block's `signer` key, and
 * that key is one the person running the scan trusts.
 *
 * The `signer` field is the block's own claim, so it decides nothing by itself:
 * whoever edits a file can generate a key pair, sign with it and name it. The
 * trusted keys come from outside the scanned tree (`trustedSignersFor`). The
 * timestamps sit inside the signed bytes so an altered `signed_at` or
 * `expires_at` breaks the signature instead of riding along unsigned.
 *
 * Everything else is unsigned, however signature-like it looks: a bare
 * `opena2a_signature:` field, `opena2a_signature: unsigned`, an
 * `opena2a-guard hash=` digest a file carries of itself, a `BEGIN SIGNATURE`
 * line, or a block whose hash no longer matches the content. A hash a file
 * carries of itself proves nothing about who wrote it: anyone who edits the
 * file can recompute it. Only a signature that verifies under a key does.
 */
import { verify } from '@opena2a/aim-core';
import * as crypto from 'crypto';
import { resolveProjectStore, storedIdentityPublicKey } from '../store/project-store';

export const SIGNCRYPT_OPEN = '<!-- opena2a:signcrypt -->';
export const SIGNCRYPT_CLOSE = '<!-- /opena2a:signcrypt -->';

/** The `---` line the writer puts between the content and the block. */
const SEPARATOR = '\n---\n';

const PINNED_HASH = /^sha256:([0-9a-f]{64})$/;
/** An Ed25519 signature is 64 bytes. */
const SIGNATURE_HEX = /^[0-9a-f]{128}$/;
/** An Ed25519 public key is 32 bytes: 43 base64 characters and one pad. */
const SIGNER_BASE64 = /^[A-Za-z0-9+/]{43}=$/;

export interface SigncryptBlockFields {
  /** Hex sha256 of the content the block follows. */
  hash: string;
  /** Hex Ed25519 signature over the hash bytes, or `unsigned`. */
  signatureHex: string;
  /** Base64 Ed25519 public key, or `none`. */
  signerKey: string;
  signedAt: string;
  expiresAt: string;
}

/**
 * Why a file did not verify. `unverified` means the block's hash still
 * matches the content but no signature verifies over it: the file is pinned,
 * not signed. `untrusted-signer` means the signature verifies under the
 * block's key but the person running the scan does not trust that key.
 */
export type UnsignedReason =
  | 'no-block'
  | 'incomplete-block'
  | 'content-after-block'
  | 'malformed-block'
  | 'hash-mismatch'
  | 'unverified'
  | 'untrusted-signer';

export type SignatureVerdict =
  | { signed: true; signer: string; hash: string }
  | { signed: false; reason: UnsignedReason };

/** The block exactly as the signcrypt writer appends it, separator first. */
export function buildSigncryptBlock(fields: SigncryptBlockFields): string {
  return [
    '',
    '---',
    SIGNCRYPT_OPEN,
    `pinned_hash: sha256:${fields.hash}`,
    `opena2a_signature: ${fields.signatureHex}`,
    `signer: ${fields.signerKey}`,
    `signed_at: ${fields.signedAt}`,
    `expires_at: ${fields.expiresAt}`,
    SIGNCRYPT_CLOSE,
  ].join('\n') + '\n';
}

/** Environment setting: base64 signer keys, separated by commas or whitespace. */
export const TRUSTED_SIGNERS_ENV = 'OPENA2A_TRUSTED_SIGNERS';

/**
 * The exact bytes an Ed25519 signature covers: the content hash and both
 * timestamps. The writer and the verifier both build them here.
 */
export function signcryptSignedBytes(hash: string, signedAt: string, expiresAt: string): Buffer {
  return Buffer.from(['opena2a-signcrypt-v1', hash, signedAt, expiresAt].join('\n'), 'utf8');
}

/**
 * The signer keys the person running the scan trusts for `target`: the
 * identity in the project's user store, which `fix-all --with-aim` signs with,
 * and any keys in `OPENA2A_TRUSTED_SIGNERS`. Nothing here is read from the
 * scanned tree.
 */
export function trustedSignersFor(target: string): string[] {
  const keys: string[] = [];
  try {
    const key = storedIdentityPublicKey(resolveProjectStore(target).identityPath);
    if (key) keys.push(key);
  } catch {
    // No resolvable store: no stored identity to trust.
  }
  for (const key of (process.env[TRUSTED_SIGNERS_ENV] ?? '').split(/[\s,]+/)) {
    if (key) keys.push(key);
  }
  return keys;
}

interface LocatedBlock {
  /** The bytes the block covers: everything before it, separator excluded. */
  body: string;
  /** The text between the open and close markers. */
  inner: string;
}

/** The last block in the file, and the content it covers. */
function locateBlock(content: string): LocatedBlock | UnsignedReason {
  const open = content.lastIndexOf(SIGNCRYPT_OPEN);
  if (open === -1) return 'no-block';
  const close = content.indexOf(SIGNCRYPT_CLOSE, open + SIGNCRYPT_OPEN.length);
  if (close === -1) return 'incomplete-block';
  // Anything after the block is content the signature does not cover.
  // `trim` takes off what `\s` matches, with no pattern run over the rest of the file.
  if (content.slice(close + SIGNCRYPT_CLOSE.length).trim() !== '') return 'content-after-block';
  const before = content.slice(0, open);
  return {
    body: before.endsWith(SEPARATOR) ? before.slice(0, -SEPARATOR.length) : before,
    inner: content.slice(open + SIGNCRYPT_OPEN.length, close),
  };
}

/** The content with a trailing signcrypt block removed, for re-signing. */
export function stripSigncryptBlock(content: string): string {
  const located = locateBlock(content);
  return typeof located === 'string' ? content : located.body;
}

/** Every line the writer puts between the markers, in the writer's order. */
const EXACT_BLOCK_LINES = [
  /^pinned_hash: sha256:[0-9a-f]{64}$/,
  /^opena2a_signature: (?:[0-9a-f]{128}|unsigned)$/,
  /^signer: (?:[A-Za-z0-9+/]{43}=|none)$/,
  /^signed_at: \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/,
  /^expires_at: \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/,
];

/** More characters than the writer's five lines and their line breaks can hold. */
const EXACT_BLOCK_MAX = 400;

/**
 * The content with a trailing signcrypt block removed, but only a block that
 * holds the writer's five lines and nothing else. For a reader that leaves the
 * block out of what it hashes: any other text between the markers is content,
 * and stays in.
 */
export function stripExactSigncryptBlock(content: string): string {
  const located = locateBlock(content);
  if (typeof located === 'string' || located.inner.length > EXACT_BLOCK_MAX) return content;
  const lines = located.inner.split('\n');
  const exact = lines.length === EXACT_BLOCK_LINES.length + 2
    && lines[0] === '' && lines[lines.length - 1] === ''
    && EXACT_BLOCK_LINES.every((shape, i) => shape.test(lines[i + 1]));
  return exact ? located.body : content;
}

export function sha256Hex(content: string): string {
  return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
}

const BLOCK_FIELDS = new Set(['pinned_hash', 'opena2a_signature', 'signer', 'signed_at', 'expires_at']);

export function verifySigncryptSignature(
  content: string,
  trustedSigners: readonly string[],
): SignatureVerdict {
  const located = locateBlock(content);
  if (typeof located === 'string') return { signed: false, reason: located };

  const fields = new Map<string, string>();
  for (const raw of located.inner.split('\n')) {
    const line = raw.trim();
    if (!line) continue;
    const colon = line.indexOf(':');
    if (colon <= 0) return { signed: false, reason: 'malformed-block' };
    const key = line.slice(0, colon);
    // A repeated field leaves two readings of one block; take neither.
    if (fields.has(key)) return { signed: false, reason: 'malformed-block' };
    // A field the signature does not cover would be unsigned text in a signed block.
    if (!BLOCK_FIELDS.has(key)) return { signed: false, reason: 'malformed-block' };
    fields.set(key, line.slice(colon + 1).trim());
  }

  const pinned = PINNED_HASH.exec(fields.get('pinned_hash') ?? '');
  if (!pinned) return { signed: false, reason: 'malformed-block' };
  const hash = pinned[1];
  if (sha256Hex(located.body) !== hash) return { signed: false, reason: 'hash-mismatch' };

  const signatureHex = fields.get('opena2a_signature') ?? '';
  const signer = fields.get('signer') ?? '';
  const signedAt = fields.get('signed_at') ?? '';
  const expiresAt = fields.get('expires_at') ?? '';
  if (!signedAt || !expiresAt) return { signed: false, reason: 'malformed-block' };
  if (!SIGNATURE_HEX.test(signatureHex) || !SIGNER_BASE64.test(signer)) {
    return { signed: false, reason: 'unverified' };
  }
  const publicKey = Buffer.from(signer, 'base64');
  if (publicKey.length !== 32) return { signed: false, reason: 'unverified' };
  let ok = false;
  try {
    ok = verify(signcryptSignedBytes(hash, signedAt, expiresAt), Buffer.from(signatureHex, 'hex'), publicKey);
  } catch {
    ok = false;
  }
  if (!ok) return { signed: false, reason: 'unverified' };
  if (!trustedSigners.includes(signer)) return { signed: false, reason: 'untrusted-signer' };
  return { signed: true, signer, hash };
}

/**
 * True when the file carries a signature block and the block does not verify:
 * it is not closed, text follows it, its fields do not parse, its hash is not
 * the hash of the content, or no signature verifies under its signer key. A
 * failed authenticity check, which a reader reports above a file that was
 * never signed.
 *
 * False for the two other reasons. `no-block`: nothing was signed, so nothing
 * failed. `untrusted-signer`: the block verifies, and the person running the
 * scan has not put its key among the trusted ones.
 */
export function blockFailsVerification(reason: UnsignedReason): boolean {
  switch (reason) {
    case 'no-block':
    case 'untrusted-signer':
      return false;
    case 'incomplete-block':
    case 'content-after-block':
    case 'malformed-block':
    case 'hash-mismatch':
    case 'unverified':
      return true;
  }
}

/** The check that reports what `verifySigncryptSignature` found on a skill file. */
export const SKILL_SIGNATURE_CHECK_ID = 'SKILL-001';

/**
 * True for the signature verdict on a skill file. Its severity says whether a
 * signature block verified and nothing about the text of the file, so a place
 * that reads a finding's severity to do less other work (read a file less,
 * report a finding lower, give a bounded place to another finding) passes
 * through this first and does that work as if the verdict were not there.
 * __tests__/nanomind-core/skill-signature-verdict-narrows-no-work.test.ts
 * lists those places and fails on one it cannot classify.
 */
export function isSkillSignatureVerdict(f: { checkId?: string }): boolean {
  return f.checkId === SKILL_SIGNATURE_CHECK_ID;
}

/** One clause for a finding message: why a file reads as unsigned. */
export function describeUnsigned(reason: UnsignedReason): string {
  switch (reason) {
    case 'no-block':
      return 'no signcrypt signature block';
    case 'incomplete-block':
      return 'the signcrypt signature block is not closed';
    case 'content-after-block':
      return 'content follows the signcrypt signature block, so the signature does not cover it';
    case 'malformed-block':
      return 'the signcrypt signature block is malformed';
    case 'hash-mismatch':
      return 'the file changed after it was signed';
    case 'unverified':
      return 'the signcrypt block pins a hash but carries no signature that verifies under its signer key and timestamps';
    case 'untrusted-signer':
      return `the signcrypt block is signed by a key that is not trusted; add the signer key to ${TRUSTED_SIGNERS_ENV} to trust it`;
  }
}
