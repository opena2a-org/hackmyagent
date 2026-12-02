/**
 * Masking shared by the evidence step of the structural detectors and the
 * report boundary (`emitFinding`).
 *
 * Leaf module: no node builtins and no scanner imports, so the semantic
 * engine can use it without reaching into the scanner.
 */

import type { ShapeId } from './credential-format';
import { isRedactionMarker } from './redacted-evidence';

/** What a masked value is replaced with. One of the spellings `redacted-evidence.ts` reads. */
export const SOURCE_LINE_MASK = '[REDACTED]';

/**
 * The password slot of a URL's userinfo: `scheme://` and the user name are
 * kept (group 1), the password (group 2) is replaced, and the `@` and host
 * stay. The password runs to the LAST `@` before the authority ends (a `/`,
 * `?`, `#`, a quote or whitespace), so a password holding an `@` is masked
 * whole. A port is never read as a password: a password must be followed by
 * an `@`.
 */
const URL_PASSWORD = /(\b[a-z][a-z0-9+.-]{0,31}:\/\/[^\s'"`<>@/?#:]{0,256}:)([^\s'"`<>/?#]{1,1024})@/gi;

/**
 * `text` with the password of every URL in it masked. `masked` is true when
 * at least one password was replaced; a slot that already holds a redaction
 * marker is left as it is and does not count.
 */
export function maskUrlPasswords(text: string): { text: string; masked: boolean } {
  let masked = false;
  const out = text.replace(URL_PASSWORD, (match: string, head: string, password: string) => {
    if (isRedactionMarker(password)) return match;
    masked = true;
    return `${head}${SOURCE_LINE_MASK}@`;
  });
  return { text: out, masked };
}

/**
 * What the evidence step masked out of the lines of one evidence record: the
 * registry shapes it can name (a URL password is a `connection-string`), and
 * nothing else. Its presence alone says something was masked.
 *
 * Carried on the evidence object under a global-registry symbol, so the report
 * boundary (`emitFinding`) can derive the finding's `redactionStatus` from it
 * without the semantic engine importing the scanner. Non-enumerable, so it
 * never reaches a serializer and never changes how evidence compares.
 */
export interface SourceLineMasking {
  readonly shapes: readonly ShapeId[];
}

const SOURCE_LINE_MASKING = Symbol.for('hackmyagent.evidence.sourceLineMasking');

/** Attach what the evidence step masked to the evidence object it built. */
export function attachSourceLineMasking<T extends object>(evidence: T, masking: SourceLineMasking): T {
  Object.defineProperty(evidence, SOURCE_LINE_MASKING, {
    value: { shapes: [...masking.shapes] },
    enumerable: false,
    configurable: false,
    writable: false,
  });
  return evidence;
}

/** What the evidence step masked out of `evidence`, or undefined when it masked nothing. */
export function sourceLineMaskingOf(evidence: unknown): SourceLineMasking | undefined {
  if (evidence === null || typeof evidence !== 'object') return undefined;
  const value = (evidence as Record<symbol, unknown>)[SOURCE_LINE_MASKING];
  if (value === null || typeof value !== 'object') return undefined;
  const shapes = (value as { shapes?: unknown }).shapes;
  return { shapes: Array.isArray(shapes) ? (shapes.filter(s => typeof s === 'string') as ShapeId[]) : [] };
}
