/**
 * The multi-line opena2a-guard hash pin that `opena2a skill create` and
 * `opena2a guard sign` write (opena2a packages/cli/src/commands/guard-signing.ts):
 *
 *   <!-- opena2a-guard
 *   pinned_hash: sha256:<hex>
 *   pinned_at: <iso>
 *   pinned_by: <label>
 *   expires_at: <iso>        (heartbeats only)
 *   -->
 *
 * The pinned hash is the sha256 of the file with the first block removed and
 * trailing whitespace trimmed, written with a `sha256:` prefix. SKILL-019
 * reads, hashes and rewrites the block here, the same way guard-signing.ts
 * does, so the scanner and `opena2a guard verify` agree on whether a pin
 * holds, and a pin re-written by `secure --fix` verifies there.
 *
 * The digest is unkeyed and lives in the file it covers: it is an integrity
 * pin, not a signature, and never decides SKILL-001.
 */
import * as crypto from 'crypto';

const PIN_BLOCK_RE = /<!-- opena2a-guard\n([\s\S]*?)-->/;

export interface GuardPin {
  /** The full matched block, as it stands in the file. */
  block: string;
  /** The `pinned_hash` value as written, `sha256:` prefix included. */
  pinnedHash: string;
  /** Every `key: value` line of the block, in order. */
  fields: ReadonlyArray<readonly [string, string]>;
}

/** The first pin block in the file, or null when there is none or it carries no `pinned_hash`. */
export function parseGuardPin(content: string): GuardPin | null {
  const match = PIN_BLOCK_RE.exec(content);
  if (!match) return null;
  const fields: Array<[string, string]> = [];
  for (const line of match[1].split('\n')) {
    const idx = line.indexOf(':');
    if (idx === -1) continue;
    fields.push([line.slice(0, idx).trim(), line.slice(idx + 1).trim()]);
  }
  const pinnedHash = fields.find(([key]) => key === 'pinned_hash')?.[1];
  if (pinnedHash === undefined) return null;
  return { block: match[0], pinnedHash, fields };
}

/** The content a pin covers: the first block removed, trailing whitespace trimmed. */
export function stripGuardPin(content: string): string {
  return content.replace(PIN_BLOCK_RE, '').trimEnd();
}

/** The hash a pin over this content carries, `sha256:` prefix included. */
export function guardPinHash(content: string): string {
  return 'sha256:' + crypto.createHash('sha256').update(stripGuardPin(content), 'utf-8').digest('hex');
}

/**
 * The file with its pin block replaced in place by one over the current
 * content. Every other byte of the file is kept, so it still holds exactly
 * one block. `pinned_hash`, `pinned_at` (or the older `signed_at`) and, when
 * the block had one, `expires_at` are renewed; other fields are kept as they
 * were.
 */
export function repinGuard(content: string, pin: GuardPin, now: Date): string {
  const hash = guardPinHash(content);
  const at = now.toISOString();
  const expiry = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000).toISOString();
  const lines = ['<!-- opena2a-guard'];
  for (const [key, value] of pin.fields) {
    if (key === 'pinned_hash') lines.push(`pinned_hash: ${hash}`);
    else if (key === 'pinned_at' || key === 'signed_at') lines.push(`${key}: ${at}`);
    else if (key === 'expires_at') lines.push(`expires_at: ${expiry}`);
    else lines.push(`${key}: ${value}`);
  }
  lines.push('-->');
  const block = lines.join('\n');
  // A function replacement, so `$` in a field value is never read as a pattern.
  return content.replace(pin.block, () => block);
}
