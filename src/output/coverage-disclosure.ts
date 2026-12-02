/**
 * Coverage caps, for the report FILES (#926).
 *
 * `secure` counts a capped category as `partial` on its terminal coverage line
 * and `--json` carries every cap in `coverage.truncations`. The SARIF and HTML
 * writers were handed neither, so a clean SARIF or HTML report over a tree
 * past a file cap read as a clean result for the whole tree.
 *
 * The records are the scanner's own: layer, cap, the check prefixes the layer
 * covers, and the reason the scanner wrote. Counts only; no scanned path.
 */
import type { CoverageTruncationRecord } from '../hardening/security-check';

/** What a report file needs to know about the semantic pass's file cap. */
export interface SemanticCap {
  /** True when the semantic walk stopped at its cap. */
  truncated: boolean | undefined;
  /** Files the semantic pass compiled, which is the cap when `truncated`. */
  compiled: number;
  /** Prefixes the semantic layer credits. */
  prefixes: readonly string[];
}

/**
 * Every cap that stopped this run short of the whole tree: the ledger's
 * records, then the semantic pass's cap when it bit. The semantic record has
 * the shape and wording the terminal coverage line registers for it, so the
 * file and the terminal name the same caps.
 */
export function reportTruncations(
  ledger: readonly CoverageTruncationRecord[] | undefined,
  semantic?: SemanticCap,
): CoverageTruncationRecord[] {
  const out = (ledger ?? []).map((t) => ({ ...t, prefixes: [...t.prefixes] }));
  if (semantic?.truncated) {
    out.push({
      layer: 'semantic',
      cap: semantic.compiled,
      prefixes: [...semantic.prefixes],
      reason: `semantic pass capped at ${semantic.compiled} files — source beyond the cap was not compiled`,
    });
  }
  return out;
}

/**
 * The HTML coverage line, or undefined when no cap bit. Plain text; the
 * caller escapes it.
 */
export function truncationSentence(truncations: readonly CoverageTruncationRecord[]): string | undefined {
  if (truncations.length === 0) return undefined;
  const n = truncations.length;
  return (
    `Coverage: partial. ${n} file cap${n === 1 ? '' : 's'} stopped this scan short of the whole tree, ` +
    'so a clean result covers only the files read. The checks each cap limits are listed below.'
  );
}
