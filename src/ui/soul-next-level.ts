/**
 * The "Next level" block `scan-soul --verbose` prints under the conformance
 * level (opena2a-standards/agent-governance-spec#41).
 *
 * The specification's audit procedure (conformance.md) has the scanner report
 * the missing controls needed for the next level. `--json` carries them as
 * `missingForNextLevel`; this builds the text for the same record, so the two
 * channels name the same controls.
 *
 * Every word here is the tool's own: the level names, and the id, severity,
 * name and domain of a control as the control catalog writes them. Nothing is
 * read from the scanned file.
 */
import type { SoulScanResult } from '../soul/scanner';

/** Width of the widest control severity, so the names line up. */
const SEVERITY_WIDTH = 'CRITICAL'.length;

/**
 * Build the block. The first line is the heading, the rest are its detail
 * lines, already indented under it; all plain text, the caller paints them.
 * Returns no line for a result that carries no `missingForNextLevel`.
 */
export function soulNextLevelLines(
  result: Pick<SoulScanResult, 'missingForNextLevel' | 'score' | 'insufficientFile'>,
): string[] {
  const next = result.missingForNextLevel;
  if (!next) return [];
  if (next.level === null) {
    return ['Next level none — HARDENED is the highest conformance level.'];
  }
  const levelName = next.level.toUpperCase();
  const count = next.controls.length;
  const lines: string[] = [
    count === 0
      ? `Next level ${levelName} — every applicable control it requires was detected.`
      : `Next level ${levelName} — ${count} applicable control${count === 1 ? '' : 's'} it requires `
        + `${count === 1 ? 'was' : 'were'} not detected:`,
  ];
  const detailIndent = ' '.repeat(10);
  for (const control of next.controls) {
    lines.push(
      `${detailIndent}${control.id}  ${control.severity.padEnd(SEVERITY_WIDTH)}  ${control.name} (${control.domain})`,
    );
  }
  if (!next.scoreMet && next.scoreRequired !== null) {
    lines.push(`${detailIndent}Score ${result.score}/100 is under the ${next.scoreRequired} ${levelName} requires.`);
  }
  // A file under the section 2.3 minimum reads `none` whatever its controls
  // say, so the minimum is part of what the next level needs.
  if (result.insufficientFile) {
    const ins = result.insufficientFile;
    lines.push(
      `${detailIndent}The file is under the minimum for a governance file: `
      + `${ins.characters} of ${ins.minimumCharacters} characters, `
      + `${ins.headings} of ${ins.minimumHeadings} headings.`,
    );
  }
  return lines;
}
