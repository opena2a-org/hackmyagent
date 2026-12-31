/**
 * What tells apart two findings whose messages the report boundary made equal.
 *
 * The boundary replaces every value a finding of the scan reported as a
 * credential by one fixed marker. Two findings that differed only in that
 * value then carry the same message, and a consumer that identifies a finding
 * by its message (`secure --range` and `--staged` do, for a finding with no
 * line: `classifyAgainstBase` in `src/change-scope.ts`) would take a changed
 * finding for the one the base already had and leave it out of the report,
 * the score and the exit code.
 *
 * So the boundary records, beside the message and never in it, a digest of
 * the reported values the message held, in the order it held them. Equal
 * messages over equal values give equal digests; a message over another value
 * gives another digest.
 *
 * The digest is keyed with bytes drawn once per process and held nowhere
 * else, so a value cannot be recovered from it, by search or otherwise, and
 * it means nothing outside the process that made it. It rides under a symbol
 * key: no JSON channel, report or publish payload carries it, and it is
 * compared only between two scans of one run.
 */
import { createHmac, randomBytes } from 'node:crypto';

/** Key of the digest on a finding that crossed the boundary. */
export const REPORTED_VALUE_IDENTITY: unique symbol = Symbol('hackmyagent.reportedValueIdentity');

/** A finding as far as this module reads it. */
export interface ReportedValueIdentityCarrier {
  readonly [REPORTED_VALUE_IDENTITY]?: string;
}

const PROCESS_KEY = randomBytes(32);

/**
 * The reported values `text` holds, one entry per occurrence, in the order
 * they stand in it. The values are taken longest first, as the boundary
 * replaces them, so a value that is part of a longer one is not counted
 * inside it.
 */
function occurrencesInOrder(text: string, values: readonly string[]): string[] {
  const ordered = [...new Set(values.filter(v => typeof v === 'string' && v.length > 0))].sort(
    (a, b) => b.length - a.length || (a < b ? -1 : a > b ? 1 : 0),
  );
  // Text still to be searched is a string; a value already found is its index.
  let parts: Array<string | number> = [text];
  ordered.forEach((value, index) => {
    const next: Array<string | number> = [];
    for (const part of parts) {
      if (typeof part !== 'string' || !part.includes(value)) {
        next.push(part);
        continue;
      }
      part.split(value).forEach((piece, i) => {
        if (i > 0) next.push(index);
        next.push(piece);
      });
    }
    parts = next;
  });
  return parts.filter((p): p is number => typeof p === 'number').map(i => ordered[i]);
}

/**
 * The digest for a message that held reported values before the boundary
 * removed them, or `prior` unchanged when it held none. `prior` is the digest
 * the finding already carried from an earlier crossing: it is folded in, so a
 * second crossing never forgets what the first removed.
 */
export function reportedValueIdentity(
  messageBeforeRedaction: string | undefined,
  reportedCredentialValues: readonly string[],
  prior: string | undefined,
): string | undefined {
  const known = typeof prior === 'string' && prior.length > 0 ? prior : undefined;
  if (typeof messageBeforeRedaction !== 'string' || reportedCredentialValues.length === 0) return known;
  const held = occurrencesInOrder(messageBeforeRedaction, reportedCredentialValues);
  if (held.length === 0) return known;
  return createHmac('sha256', PROCESS_KEY)
    .update(JSON.stringify([known ?? null, held]))
    .digest('hex');
}
