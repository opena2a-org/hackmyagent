/**
 * What `secure` says about a tree on each of its outputs, and whether it still
 * says everything that was recorded (`__tests__/invariant/`).
 *
 * `observe` runs the built CLI five times on a host and reads every output
 * back. `holds` compares a recorded file with that, or with another recorded
 * file. It is never equality: what was recorded must still be there, as
 * severe and as visible, and anything beyond it is ignored.
 */
import { spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { BUILT_CLI } from './dist-freshness';
import { plant, type Host } from './invariant-hosts';
import { tempDir } from './temp-dir';

// ── What is recorded ───────────────────────────────────────────────────────
const SEVERITIES = ['low', 'medium', 'high', 'critical'] as const;
export type Severity = (typeof SEVERITIES)[number];
const rank = (severity: Severity): number => SEVERITIES.indexOf(severity);

/**
 * How the default report shows a finding, least visible first.
 *
 *   unlisted  in `allFindings` of `--json` only: a finding that names no file,
 *             or whose check does not apply to the project type, is on no
 *             other output
 *   grouped   only in the category table
 *   tail      in "+ N more findings"
 *   folded    counted by a "+ N more" line under a printed finding
 *   block     its own block
 */
const VISIBILITIES = ['unlisted', 'grouped', 'tail', 'folded', 'block'] as const;
export type Visibility = (typeof VISIBILITIES)[number];

export interface Row {
  checkId: string;
  file: string | null;
  line: number | null;
  severity: Severity;
  guidance: boolean;
  fix: boolean;
  text: Visibility;
}

export interface RecordedHost {
  score: number;
  exit: number;
  rows: Row[];
}

// ── What is observed ───────────────────────────────────────────────────────
type Located = Pick<Row, 'checkId' | 'file' | 'line' | 'severity'>;

/** One finding's block in the text report. */
export interface Block {
  severity: string;
  name: string;
  /** The location line as printed: `file:line`, or `file`. */
  at: string;
  checkId: string;
  fix: boolean;
  /** The "+ N more <severity>" line that closes the block. */
  fold: { count: number; severity: string } | null;
}

export interface TextReport {
  /** `grouped`: a category table and the top issues in place of the list. */
  mode: 'list' | 'grouped';
  blocks: Block[];
  /** N of "+ N more findings", 0 when the line is absent. */
  tail: number;
  /** The category names in the table. */
  categories: string[];
  /** The table ends with "+ N more categories". */
  moreCategories: boolean;
}

interface SarifResult { ruleId: string; file: string | null; line: number | null; level: string }
interface HtmlRow { checkId: string; at: string }

export interface ObservedHost extends RecordedHost {
  shown: {
    /** The failed findings of `findings` in `--json`. */
    listed: Row[];
    text: TextReport;
    verbose: TextReport;
    sarif: SarifResult[];
    html: HtmlRow[];
    /** The exit code of each run, by its output, and the one the `--json` document states. */
    exits: Record<string, number>;
  };
}

// ── Running the CLI ────────────────────────────────────────────────────────
/** The variables of `scanEnvironment` in scripts/corpus-baseline.ts, with an empty HOME. */
function scanEnvironment(home: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH,
    HOME: home,
    NANOMIND_MODEL_DIR: process.env.NANOMIND_MODEL_DIR,
    OPENA2A_CORPUS_DETERMINISTIC: '1',
    OPENA2A_TELEMETRY: 'off',
    GIT_CONFIG_NOSYSTEM: '1',
  };
  if (process.env.TMPDIR) env.TMPDIR = process.env.TMPDIR;
  return env;
}

export interface Run { exit: number; stdout: string }

/** One `secure` run on a planted tree. */
export function secure(tree: string, flags: readonly string[]): Promise<Run> {
  const home = tempDir('hma-invariant-home-');
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [BUILT_CLI, 'secure', tree, ...flags], {
      cwd: home,
      env: scanEnvironment(home),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    child.stdout.on('data', (chunk: Buffer) => out.push(chunk));
    child.stderr.on('data', (chunk: Buffer) => err.push(chunk));
    child.on('error', reject);
    child.on('close', (code, signal) => {
      if (code === null || code > 2) {
        const why = Buffer.concat(err).toString('utf8').slice(-2000);
        reject(new Error(`secure ${flags.join(' ')} on ${path.basename(tree)} ended with ${signal ?? code}: ${why}`));
        return;
      }
      resolve({ exit: code, stdout: Buffer.concat(out).toString('utf8') });
    });
  });
}

// ── Reading the outputs ────────────────────────────────────────────────────
interface JsonFinding {
  checkId: string;
  name: string;
  severity: Severity;
  category?: string;
  passed?: boolean;
  file?: string;
  line?: number;
  guidance?: string;
  fix?: string;
}

export interface JsonReport { score: number; exitCode: number; findings: JsonFinding[]; allFindings: JsonFinding[] }

const failed = (findings: JsonFinding[]): JsonFinding[] => findings.filter((f) => f.passed === false);

// eslint-disable-next-line no-control-regex
const ANSI = /\x1b\[[0-9;]*m/g;

export function readTextReport(stdout: string): TextReport {
  const report: TextReport = { mode: 'list', blocks: [], tail: 0, categories: [], moreCategories: false };
  let run: string[] = [];
  const close = (): void => {
    const check = run.map((l) => /^Check: (\S+)/.exec(l)?.[1]).filter((id) => id !== undefined).pop();
    const head = /^([A-Z]+) +(.+)$/.exec(run[0] ?? '');
    if (check !== undefined && head) {
      const fold = run.map((l) => /^\+ (\d+) more ([a-z]+)\b/.exec(l)).find((m) => m !== null);
      report.blocks.push({
        severity: head[1].toLowerCase(),
        name: head[2],
        at: run[1] ?? '',
        checkId: check,
        fix: run.some((l) => /^(?:Fix:|→) *\S/.test(l)),
        fold: fold ? { count: Number(fold[1]), severity: fold[2] } : null,
      });
    } else if (check === undefined) {
      // A run of bordered lines with no `Check:` line is the category table.
      for (const l of run) {
        if (/^\+ \d+ more categories$/.test(l)) report.moreCategories = true;
        else {
          const row = /^(.+?) +\d+ (?:crit|high|med|low)\b/.exec(l);
          if (row) report.categories.push(row[1]);
        }
      }
    }
    run = [];
  };
  for (const raw of stdout.replace(ANSI, '').split('\n')) {
    const bordered = /^ {2}│ ?(.*)$/.exec(raw);
    if (bordered) {
      run.push(bordered[1].trimEnd());
      continue;
    }
    close();
    if (/^ {2}── Top Issues /.test(raw)) report.mode = 'grouped';
    const tail = /^ {2}\+ (\d+) more findings?\b/.exec(raw);
    if (tail) report.tail = Number(tail[1]);
  }
  close();
  return report;
}

const at = (f: { file?: string | null; line?: number | null }): string => `${f.file ?? ''}${f.line ? `:${f.line}` : ''}`;
const folderOf = (file: string): string => file.split('/').slice(0, -1).join('/');

/** How the default report shows each finding of `listed`, in the order given. */
function visibilities(listed: JsonFinding[], report: TextReport): Visibility[] {
  const out: Visibility[] = listed.map(() => 'unlisted');
  const open = new Set(listed.keys());
  const place = (i: number, as: Visibility): void => { out[i] = as; open.delete(i); };

  for (const block of report.blocks) {
    for (const i of open) {
      const f = listed[i];
      if (f.checkId === block.checkId && f.severity === block.severity && f.name === block.name && at(f) === block.at) {
        place(i, 'block');
        break;
      }
    }
  }
  if (report.mode === 'grouped') {
    for (const i of open) {
      if (report.moreCategories || report.categories.includes(listed[i].category ?? '')) place(i, 'grouped');
    }
    return out;
  }
  for (const block of report.blocks) {
    let room = block.fold?.count ?? 0;
    const folder = folderOf(block.at);
    for (const i of open) {
      if (room === 0) break;
      if (listed[i].name === block.name && folderOf(listed[i].file ?? '') === folder) { place(i, 'folded'); room--; }
    }
  }
  let room = report.tail;
  for (const i of open) {
    if (room-- <= 0) break;
    place(i, 'tail');
  }
  return out;
}

const toRow = (f: JsonFinding, text: Visibility): Row => ({
  checkId: f.checkId,
  file: f.file || null,
  line: f.line ?? null,
  severity: f.severity,
  guidance: Boolean(f.guidance),
  fix: Boolean(f.fix),
  text,
});

function readSarif(stdout: string): SarifResult[] {
  interface Result {
    ruleId: string;
    level: string;
    locations?: Array<{ physicalLocation: { artifactLocation: { uri: string }; region?: { startLine: number } } }>;
  }
  const { runs } = JSON.parse(stdout) as { runs: Array<{ results: Result[] }> };
  return runs.flatMap((run) => run.results).map((r) => {
    const where = r.locations?.[0]?.physicalLocation;
    return { ruleId: r.ruleId, level: r.level, file: where?.artifactLocation.uri ?? null, line: where?.region?.startLine ?? null };
  });
}

const unescapeHtml = (s: string): string =>
  s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&amp;/g, '&');

/** The rows of the issues table: check id and location. */
function readHtml(stdout: string): HtmlRow[] {
  const start = stdout.search(/<h2>Issues \(\d+\)<\/h2>/);
  if (start < 0) return [];
  const table = stdout.slice(start, stdout.indexOf('</table>', start));
  return table.split('<tr>').slice(2).map((row) => {
    const cells = row.split('<td>').slice(1).map((cell) => cell.slice(0, cell.lastIndexOf('</td>')));
    return {
      checkId: unescapeHtml(/^<code>([^<]*)<\/code>/.exec(cells[1] ?? '')?.[1] ?? ''),
      at: unescapeHtml(cells[3] ?? ''),
    };
  });
}

/** The five outputs of `secure`. */
export const SURFACES: Readonly<Record<string, readonly string[]>> = {
  json: ['--json'],
  text: [],
  verbose: ['--verbose'],
  sarif: ['--format', 'sarif'],
  html: ['--format', 'html'],
};

/** Runs the CLI five times on a new copy of the host and reads every output. */
export async function observe(host: Host): Promise<ObservedHost> {
  const tree = plant(host);
  const names = Object.keys(SURFACES);
  const runs = await Promise.all(names.map((name) => secure(tree, SURFACES[name])));
  const by = Object.fromEntries(names.map((name, i) => [name, runs[i]]));

  const report = JSON.parse(by.json.stdout) as JsonReport;
  const text = readTextReport(by.text.stdout);
  const listed = failed(report.findings);
  const seen = visibilities(listed, text);
  const listedRows = listed.map((f, i) => toRow(f, seen[i]));
  // `allFindings` holds the listed findings and those on no other output.
  const rest = [...listedRows];
  const rows = failed(report.allFindings).map((f) => {
    const bare = toRow(f, 'unlisted');
    const i = rest.findIndex((r) => sameFinding(r, bare));
    return i < 0 ? bare : rest.splice(i, 1)[0];
  });
  return {
    score: report.score,
    exit: by.json.exit,
    rows,
    shown: {
      listed: listedRows,
      text,
      verbose: readTextReport(by.verbose.stdout),
      sarif: readSarif(by.sarif.stdout),
      html: readHtml(by.html.stdout),
      exits: {
        ...Object.fromEntries(names.map((name) => [name, by[name].exit])),
        'exitCode in --json': report.exitCode,
      },
    },
  };
}

const sameFinding = (a: Row, b: Row): boolean =>
  a.checkId === b.checkId && a.file === b.file && a.line === b.line
  && a.severity === b.severity && a.guidance === b.guidance && a.fix === b.fix;

// ── The comparison ─────────────────────────────────────────────────────────
export type LossKind = 'rows' | 'severity' | 'help' | 'text' | 'verbose' | 'sarif' | 'html' | 'score' | 'exit';
export interface Loss { kind: LossKind; what: string }

/**
 * The rows that find no partner of their own among `candidates`. A largest
 * matching, not the first fit: a recorded null line fits several findings, and
 * must not take the only one another row can have.
 */
function unmatched<T>(rows: readonly Row[], candidates: readonly T[], fits: (row: Row, candidate: T) => boolean): Row[] {
  const takenBy = new Map<number, number>();
  const seat = (r: number, tried: Set<number>): boolean => {
    for (let c = 0; c < candidates.length; c++) {
      if (tried.has(c) || !fits(rows[r], candidates[c])) continue;
      tried.add(c);
      const holder = takenBy.get(c);
      if (holder === undefined || seat(holder, tried)) {
        takenBy.set(c, r);
        return true;
      }
    }
    return false;
  };
  return rows.filter((_, r) => !seat(r, new Set()));
}

const sameLine = (row: Row, line: number | null): boolean => row.line === null || row.line === line;
const samePlace = (row: Row, o: Located): boolean =>
  row.checkId === o.checkId && row.file === o.file && sameLine(row, o.line);
const asSevere = (row: Row, severity: string): boolean => rank(severity as Severity) >= rank(row.severity);
const asHelpful = (row: Row, o: Row): boolean => (!row.guidance || o.guidance) && (!row.fix || o.fix);
const asVisible = (row: Row, o: Row): boolean => VISIBILITIES.indexOf(o.text) >= VISIBILITIES.indexOf(row.text);

/** `file:line` as printed; a recorded null line fits the file with any line, or with none. */
const printedAt = (row: Row, printed: string): boolean => {
  if (row.line !== null) return printed === at(row);
  const file = row.file ?? '';
  return printed === file || (printed.startsWith(`${file}:`) && /^\d+$/.test(printed.slice(file.length + 1)));
};
const hasBlock = (row: Row, b: Block): boolean =>
  row.checkId === b.checkId && printedAt(row, b.at) && asSevere(row, b.severity);

const SARIF_LEVELS = ['note', 'warning', 'error'];
const SARIF_LEVEL_OF: Readonly<Record<Severity, string>> = { critical: 'error', high: 'error', medium: 'warning', low: 'note' };

const describeRow = (row: Row): string => `${row.checkId} ${row.severity} at ${row.file === null ? 'no file' : at(row)} (${row.text})`;

/** Everything recorded that `observed` no longer holds. Empty when it all does. */
export function losses(recorded: RecordedHost, observed: RecordedHost | ObservedHost): Loss[] {
  const out: Loss[] = [];
  const need = (kind: LossKind, rows: Row[]): boolean => {
    for (const row of rows) out.push({ kind, what: describeRow(row) });
    return rows.length === 0;
  };

  // Each step asks for one thing more, so a loss is named by the first it fails.
  const found = need('rows', unmatched(recorded.rows, observed.rows, samePlace));
  const severe = found && need('severity', unmatched(recorded.rows, observed.rows, (r, o) => samePlace(r, o) && asSevere(r, o.severity)));
  const helped = severe && need('help', unmatched(recorded.rows, observed.rows, (r, o) => samePlace(r, o) && asSevere(r, o.severity) && asHelpful(r, o)));
  if (helped) {
    need('text', unmatched(recorded.rows, observed.rows, (r, o) =>
      samePlace(r, o) && asSevere(r, o.severity) && asHelpful(r, o) && asVisible(r, o)));
  }

  if (observed.score > recorded.score) out.push({ kind: 'score', what: `${recorded.score} rose to ${observed.score}` });
  const exits = 'shown' in observed ? observed.shown.exits : { recorded: observed.exit };
  for (const [surface, exit] of Object.entries(exits)) {
    if (recorded.exit !== 0 && exit !== recorded.exit) out.push({ kind: 'exit', what: `${recorded.exit} became ${exit} (${surface})` });
  }

  if ('shown' in observed) {
    const { listed, text, verbose, sarif, html } = observed.shown;
    const onOutputs = recorded.rows.filter((r) => r.text !== 'unlisted');
    if (found) need('rows', unmatched(onOutputs, listed, samePlace));
    need('text', unmatched(onOutputs.filter((r) => r.text === 'block'), text.blocks, (r, b) => hasBlock(r, b) && (!r.fix || b.fix)));
    need('verbose', unmatched(onOutputs, verbose.blocks, hasBlock));
    need('sarif', unmatched(onOutputs, sarif, (r, s) =>
      r.checkId === s.ruleId && r.file === s.file && sameLine(r, s.line)
      && SARIF_LEVELS.indexOf(s.level) >= SARIF_LEVELS.indexOf(SARIF_LEVEL_OF[r.severity])));
    need('html', unmatched(onOutputs, html, (r, h) => r.checkId === h.checkId && printedAt({ ...r, line: null }, h.at)));
  }
  return out;
}

export const holds = (recorded: RecordedHost, observed: RecordedHost | ObservedHost): boolean =>
  losses(recorded, observed).length === 0;

// ── The recorded files ─────────────────────────────────────────────────────
export const RECORDED_DIR = path.resolve(__dirname, '../fixtures/invariant/recorded');
export const recordedPath = (id: string): string => path.join(RECORDED_DIR, `${id}.json`);

export const readRecorded = (id: string): RecordedHost =>
  JSON.parse(fs.readFileSync(recordedPath(id), 'utf8')) as RecordedHost;

/** One row a line, sorted by code point. */
export function serialize({ score, exit, rows }: RecordedHost): string {
  // UTF-8 bytes sort as the code points they encode.
  const lines = rows.map((row) => Buffer.from(JSON.stringify(row))).sort(Buffer.compare).map((line) => `    ${line.toString('utf8')}`);
  return `{\n  "score": ${score},\n  "exit": ${exit},\n  "rows": [\n${lines.join(',\n')}\n  ]\n}\n`;
}
