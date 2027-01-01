/**
 * The grouped Findings table of `secure`, shown when a scan has more than 20
 * findings (#1111).
 *
 * One row for one label: a category two checks spell two ways (`Prompt
 * Security` and `prompt-security`) is one row, its counts summed. Rows are
 * ordered by weight, heaviest first, and the first eight are shown.
 *
 * A row names the top folders or files its findings sit in, in the order they
 * were met. Up to three are printed as they are; from a fourth on the row
 * prints the first three and ` +N more`, so a row of many folders still names
 * some of them.
 *
 * Rows past the eighth are counted on the `+ N more categories` line and
 * named, in table order, on the `not shown:` line under it, so every label of
 * the table is printed once whether its row is shown or not.
 *
 * Split out of `cli.ts` so the grouping, the order and the cut are
 * unit-testable without spawning a scan.
 */
import { categoryTableLabel } from './category-label';

/** The number of rows the table shows. */
export const FINDINGS_TABLE_ROWS = 8;
/** The number of names a row prints before ` +N more`. */
export const FINDINGS_TABLE_NAMES = 3;

type TableSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface FindingsTableInput {
  category?: string;
  name?: string;
  severity: TableSeverity;
  file?: string;
}

export interface FindingsTableRow {
  label: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  /** The top folder or file of each finding of the row, each once, in the order met. */
  names: string[];
}

export interface FindingsTable {
  /** The rows the table prints, heaviest first. */
  shown: FindingsTableRow[];
  /** The labels of the rows past the last one shown, in table order. */
  hidden: string[];
}

const weight = (r: FindingsTableRow): number => r.critical * 4 + r.high * 3 + r.medium * 2 + r.low;

export function groupFindingsTable(failed: readonly FindingsTableInput[]): FindingsTable {
  const groups = new Map<string, FindingsTableRow>();
  for (const f of failed) {
    const label = categoryTableLabel(f.category || '') || f.name || 'other';
    let g = groups.get(label);
    if (!g) {
      g = { label, critical: 0, high: 0, medium: 0, low: 0, names: [] };
      groups.set(label, g);
    }
    g[f.severity]++;
    if (f.file) {
      const name = f.file.split('/')[0] || f.file;
      if (!g.names.includes(name)) g.names.push(name);
    }
  }
  const sorted = [...groups.values()].sort((a, b) => weight(b) - weight(a));
  return {
    shown: sorted.slice(0, FINDINGS_TABLE_ROWS),
    hidden: sorted.slice(FINDINGS_TABLE_ROWS).map((r) => r.label),
  };
}

/** The names a row prints: all of them up to three, else the first three and ` +N more`. */
export function findingsTableNames(names: readonly string[]): string {
  if (names.length <= FINDINGS_TABLE_NAMES) return names.join(', ');
  return `${names.slice(0, FINDINGS_TABLE_NAMES).join(', ')} +${names.length - FINDINGS_TABLE_NAMES} more`;
}

/** How the table is coloured. Each function wraps the text it is given. */
export interface FindingsTablePaint {
  dim: (s: string) => string;
  critical: (s: string) => string;
  high: (s: string) => string;
}

const PLAIN: FindingsTablePaint = { dim: (s) => s, critical: (s) => s, high: (s) => s };

/** The lines of the table, one per row, then the two lines for the rows not shown. */
export function findingsTableLines(table: FindingsTable, paint: FindingsTablePaint = PLAIN): string[] {
  const lines: string[] = [];
  for (const row of table.shown) {
    const counts: string[] = [];
    if (row.critical > 0) counts.push(paint.critical(`${row.critical} crit`));
    if (row.high > 0) counts.push(paint.high(`${row.high} high`));
    if (row.medium > 0) counts.push(paint.dim(`${row.medium} med`));
    if (row.low > 0) counts.push(paint.dim(`${row.low} low`));
    const names = `  ${paint.dim(findingsTableNames(row.names))}`;
    lines.push(`  ${paint.dim('│')} ${row.label.padEnd(26)} ${counts.join(', ')}${names}`);
  }
  if (table.hidden.length > 0) {
    lines.push(`  ${paint.dim(`│ + ${table.hidden.length} more categories`)}`);
    lines.push(`  ${paint.dim(`│   not shown: ${table.hidden.join(', ')}`)}`);
  }
  return lines;
}
