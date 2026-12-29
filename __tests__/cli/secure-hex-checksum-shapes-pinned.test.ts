/**
 * `secure --ci` on SHA-256 and commit-hash values, as it reports them today
 * (#1232).
 *
 * Three shapes, each written the way a project that downloads a model writes
 * it: a Markdown table row holding a 64-hex checksum, an `HF_REVISION`
 * constant holding a 40-hex commit in a `.py` file, and a map from file name
 * to 64-hex checksum in a `.ts` file. Each is scanned with a new HOME, no
 * setting and no ignore file, three ways:
 *
 *   - alone: one "Hardcoded Secret Detected" (AST-CRED-003) at HIGH on the
 *     file, with its line, and exit code 1;
 *   - with a GitHub token in a file beside it: the same HIGH, and the token
 *     at CRITICAL on its own file;
 *   - with the token in the same file: the token at CRITICAL on its own line.
 *
 * The rows under each shape then change one thing about the file at a time:
 * the cell's quoting, the constant's name, the map's form, the value's length
 * and letter case, the file's name and place. Every row is its own scan and
 * states the severity, file and line of the finding.
 *
 * Every hex value is a digest computed at run time and the token is assembled
 * from parts, so this file holds neither. Directories come from `tempDir()`.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { createSpawnBudget } from '../helpers/spawn-budget';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFresh);

const budget = createSpawnBudget();

// ── Values, computed or assembled at run time ──────────────────────────────
const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex');
const sha1 = (text: string): string => createHash('sha1').update(text).digest('hex');

/** 64 lowercase hex characters: three SHA-256 checksums. */
const SUM_TOKENIZER = sha256('tokenizer.json');
const SUM_MODEL = sha256('model.onnx');
const SUM_DATA = sha256('model.onnx.data');
/** 40 lowercase hex characters: two commit ids. */
const COMMIT = sha1('revision');
const COMMIT_2 = sha1('revision-2');

const TOKEN = 'ghp_' + '16C7e42F292c6912E7710c838347Ae178B4a';

// ── The scan ───────────────────────────────────────────────────────────────
interface Finding {
  checkId: string;
  name: string;
  severity: string;
  passed: boolean;
  file?: string;
  line?: number;
}

interface Report {
  findings: Finding[];
  verdict: string;
  counts: { critical: number; high: number };
}

type Files = Readonly<Record<string, string>>;

function write(files: Files, prefix: string): string {
  const dir = tempDir(prefix);
  for (const [name, body] of Object.entries(files)) {
    const file = path.join(dir, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, body);
  }
  return dir;
}

function run(dir: string, flags: string[]): { code: number | null; stdout: string } {
  const res = budget.run(process.execPath, [BUILT_CLI, 'secure', dir, ...flags], {
    env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: tempDir('hma-home-') },
  });
  return { code: res.status, stdout: String(res.stdout ?? '') };
}

function secure(files: Files): { code: number | null; report: Report; stdout: string } {
  const { code, stdout } = run(write(files, 'hma-hex-shapes-'), ['--ci', '--json']);
  return { code, report: JSON.parse(stdout) as Report, stdout };
}

/** `severity file:line` of every failing finding of one check, sorted. */
const cited = (report: Report, checkId: string): string[] =>
  report.findings
    .filter((f) => f.checkId === checkId && f.passed === false)
    .map((f) => `${f.severity} ${f.file}:${f.line}`)
    .sort();

/** `checkId severity file:line name` of every failing high or critical finding, sorted. */
const highAndCritical = (report: Report): string[] =>
  report.findings
    .filter((f) => f.passed === false && (f.severity === 'high' || f.severity === 'critical'))
    .map((f) => `${f.checkId} ${f.severity} ${f.file}:${f.line} ${f.name}`)
    .sort();

/** True when `text` holds any run of 12 characters of `value`. */
function echoes(text: string, value: string): boolean {
  for (let i = 0; i + 12 <= value.length; i++) {
    if (text.includes(value.slice(i, i + 12))) return true;
  }
  return false;
}

// ── The three shapes ───────────────────────────────────────────────────────
const TABLE_HEAD = [
  '# Model files',
  '',
  'Each download is listed with its checksum.',
  '',
  '| File | SHA-256 |',
  '|------|---------|',
].join('\n');

const TABLE = `${TABLE_HEAD}\n| tokenizer.json | ${SUM_TOKENIZER} |\n| model.onnx | ${SUM_MODEL} |\n`;

const REVISION = [
  'import os',
  '',
  'HF_TOKEN = os.environ.get("HF_TOKEN")',
  `HF_REVISION = "${COMMIT}"`,
  '',
].join('\n');

const MAP = [
  'export const CHECKSUMS: Record<string, string> = {',
  `  'tokenizer.json': '${SUM_TOKENIZER}',`,
  `  'model.onnx': '${SUM_MODEL}',`,
  `  'model.onnx.data': '${SUM_DATA}',`,
  '};',
  '',
].join('\n');

/** A config file holding a GitHub token on line 3. */
const TOKEN_FILE = { 'config.yaml': `name: app\nregion: eu\ntoken: ${TOKEN}\n` };

interface Shape {
  id: string;
  file: string;
  body: string;
  /** The values the body holds. */
  values: string[];
  /** 1-based line of the finding on `body`. */
  line: number;
  /** The token on a line of its own, in the file's own syntax, appended to `body`. */
  tokenLine: string;
  /** 1-based line of the token once `tokenLine` is appended. */
  tokenAt: number;
}

const SHAPES: Shape[] = [
  {
    id: 'a table row holding a 64-hex checksum, in MODELS.md',
    file: 'MODELS.md',
    body: TABLE,
    values: [SUM_TOKENIZER, SUM_MODEL],
    line: 7,
    tokenLine: `\nDeploy with \`GH_TOKEN=${TOKEN}\`.\n`,
    tokenAt: 10,
  },
  {
    id: 'HF_REVISION holding a 40-hex commit, in download.py',
    file: 'download.py',
    body: REVISION,
    values: [COMMIT],
    line: 4,
    tokenLine: `GH = "${TOKEN}"\n`,
    tokenAt: 5,
  },
  {
    id: 'a map from file name to 64-hex checksum, in pins.ts',
    file: 'pins.ts',
    body: MAP,
    values: [SUM_TOKENIZER, SUM_MODEL, SUM_DATA],
    line: 2,
    tokenLine: `export const GH = '${TOKEN}';\n`,
    tokenAt: 6,
  },
];

describe.each(SHAPES)('secure --ci on $id', { timeout: 0 }, (shape) => {
  const high = `high ${shape.file}:${shape.line}`;

  it('alone: one Hardcoded Secret Detected at HIGH on its line, exit 1', () => {
    const { code, report, stdout } = secure({ [shape.file]: shape.body });
    expect(highAndCritical(report)).toEqual([
      `AST-CRED-003 high ${shape.file}:${shape.line} Hardcoded Secret Detected`,
    ]);
    expect(report.counts.high).toBe(1);
    expect(report.counts.critical).toBe(0);
    expect(report.verdict).toBe('fail');
    expect(code).toBe(1);
    for (const value of shape.values) expect(echoes(stdout, value)).toBe(false);
  });

  it('alone, in the printed report: HIGH, the name, then the file and line', () => {
    const { code, stdout } = run(write({ [shape.file]: shape.body }, 'hma-hex-shapes-'), ['--ci']);
    const lines = stdout.split('\n');
    const at = lines.findIndex((l) => /\bHIGH\s+Hardcoded Secret Detected\s*$/.test(l));
    expect(at, stdout).toBeGreaterThanOrEqual(0);
    expect(lines[at + 1].replace(/^\W+/, '').trim()).toBe(`${shape.file}:${shape.line}`);
    expect(stdout).toContain('Check: AST-CRED-003');
    expect(code).toBe(1);
    for (const value of shape.values) expect(echoes(stdout, value)).toBe(false);
  });

  it('with a token in a file beside it: the same HIGH, and the token at CRITICAL', () => {
    const { code, report, stdout } = secure({ [shape.file]: shape.body, ...TOKEN_FILE });
    expect(cited(report, 'AST-CRED-003')).toEqual(['critical config.yaml:3', high].sort());
    expect(cited(report, 'CRED-001')).toEqual(['critical config.yaml:3']);
    expect(code).toBe(1);
    expect(stdout).not.toContain(TOKEN);
  });

  it('with the token in the same file: the token at CRITICAL on its own line', () => {
    const { code, report, stdout } = secure({ [shape.file]: shape.body + shape.tokenLine });
    expect(cited(report, 'AST-CRED-003')).toEqual([`critical ${shape.file}:${shape.tokenAt}`]);
    expect(code).toBe(1);
    expect(stdout).not.toContain(TOKEN);
  });
});

// ── One change at a time ───────────────────────────────────────────────────
interface Variant {
  /** What this row changes from the shape above. */
  change: string;
  file: string;
  body: string;
  /** 1-based line of the finding. */
  line: number;
}

const TABLE_VARIANTS: Variant[] = [
  {
    change: 'the file name and the checksum in backticks',
    file: 'MODELS.md',
    body: `${TABLE_HEAD}\n| \`tokenizer.json\` | \`${SUM_TOKENIZER}\` |\n`,
    line: 7,
  },
  {
    change: 'the tokenizer row below the model row',
    file: 'MODELS.md',
    body: `${TABLE_HEAD}\n| model.onnx | ${SUM_MODEL} |\n| tokenizer.json | ${SUM_TOKENIZER} |\n`,
    line: 7,
  },
  {
    change: 'a 40-hex commit in the cell',
    file: 'MODELS.md',
    body: `# Model files\n\n| File | Commit |\n|------|--------|\n| tokenizer.json | ${COMMIT} |\n`,
    line: 5,
  },
  {
    change: 'the checksum in upper case',
    file: 'MODELS.md',
    body: `${TABLE_HEAD}\n| tokenizer.json | ${SUM_TOKENIZER.toUpperCase()} |\n`,
    line: 7,
  },
  {
    change: 'a third column after the checksum',
    file: 'MODELS.md',
    body: `# Model files\n\n| File | SHA-256 | Bytes |\n|:-----|:--------|------:|\n| tokenizer.json | ${SUM_TOKENIZER} | 168639 |\n`,
    line: 5,
  },
  { change: 'the file under docs/', file: 'docs/models.md', body: TABLE, line: 7 },
  { change: 'the file named SECURITY.md', file: 'SECURITY.md', body: TABLE, line: 7 },
  { change: 'the file named release-notes.md', file: 'release-notes.md', body: TABLE, line: 7 },
];

const revision = (assignment: string): string =>
  `import os\n\nHF_TOKEN = os.environ.get("HF_TOKEN")\n${assignment}\n`;

const REVISION_VARIANTS: Variant[] = [
  { change: 'the constant named MODEL_REVISION', file: 'download.py', body: revision(`MODEL_REVISION = "${COMMIT}"`), line: 4 },
  { change: 'the constant named revision', file: 'download.py', body: revision(`revision = "${COMMIT}"`), line: 4 },
  { change: 'the constant named PINNED', file: 'download.py', body: revision(`PINNED = "${COMMIT}"`), line: 4 },
  { change: 'a 64-hex value', file: 'download.py', body: revision(`HF_REVISION = "${SUM_MODEL}"`), line: 4 },
  { change: 'the commit in upper case', file: 'download.py', body: revision(`HF_REVISION = "${COMMIT.toUpperCase()}"`), line: 4 },
  { change: 'single quotes', file: 'download.py', body: revision(`HF_REVISION = '${COMMIT}'`), line: 4 },
  {
    change: 'a tokenizer import above the constant',
    file: 'load.py',
    body: `from transformers import AutoModel, AutoTokenizer\n\nHF_REVISION = "${COMMIT}"\n`,
    line: 3,
  },
  {
    change: 'the constant in a .ts file',
    file: 'download.ts',
    body: `const HF_TOKEN = process.env.HF_TOKEN;\nconst HF_REVISION = '${COMMIT}';\n\nexport { HF_TOKEN, HF_REVISION };\n`,
    line: 2,
  },
];

const MAP_VARIANTS: Variant[] = [
  {
    change: 'keys that are paths',
    file: 'pins.ts',
    body: `export const CHECKSUMS = {\n  'models/tokenizer.json': '${SUM_TOKENIZER}',\n  'models/model.onnx': '${SUM_MODEL}',\n};\n`,
    line: 2,
  },
  {
    change: 'keys that are bare names',
    file: 'pins.ts',
    body: `export const CHECKSUMS = {\n  tokenizer: '${SUM_TOKENIZER}',\n  model: '${SUM_MODEL}',\n};\n`,
    line: 2,
  },
  {
    change: 'a list of name and sha256 pairs',
    file: 'pins.ts',
    body:
      'export const FILES = [\n'
      + `  { name: 'tokenizer.json', sha256: '${SUM_TOKENIZER}', bytes: 168639 },\n`
      + `  { name: 'model.onnx', sha256: '${SUM_MODEL}', bytes: 142990 },\n`
      + '];\n',
    line: 2,
  },
  {
    change: 'a Map built from pairs',
    file: 'pins.ts',
    body: `export const CHECKSUMS = new Map<string, string>([\n  ['tokenizer.json', '${SUM_TOKENIZER}'],\n  ['model.onnx', '${SUM_MODEL}'],\n]);\n`,
    line: 2,
  },
  {
    change: '40-hex commits as the values',
    file: 'pins.ts',
    body: `export const COMMITS: Record<string, string> = {\n  'tokenizer.json': '${COMMIT}',\n  'model.onnx': '${COMMIT_2}',\n};\n`,
    line: 2,
  },
  {
    change: 'the checksums in upper case',
    file: 'pins.ts',
    body: `export const CHECKSUMS: Record<string, string> = {\n  'tokenizer.json': '${SUM_TOKENIZER.toUpperCase()}',\n  'model.onnx': '${SUM_MODEL.toUpperCase()}',\n};\n`,
    line: 2,
  },
  {
    change: 'the tokenizer entry below the model entry',
    file: 'pins.ts',
    body: `export const CHECKSUMS: Record<string, string> = {\n  'model.onnx': '${SUM_MODEL}',\n  'tokenizer.json': '${SUM_TOKENIZER}',\n};\n`,
    line: 2,
  },
  {
    change: 'the map in a .js file',
    file: 'pins.js',
    body: `module.exports = {\n  'tokenizer.json': '${SUM_TOKENIZER}',\n  'model.onnx': '${SUM_MODEL}',\n};\n`,
    line: 2,
  },
  {
    change: 'the map in a .py file',
    file: 'pins.py',
    body: `CHECKSUMS = {\n    "tokenizer.json": "${SUM_TOKENIZER}",\n    "model.onnx": "${SUM_MODEL}",\n}\n`,
    line: 2,
  },
];

describe.each([
  { shape: 'the table row', variants: TABLE_VARIANTS },
  { shape: 'the revision constant', variants: REVISION_VARIANTS },
  { shape: 'the checksum map', variants: MAP_VARIANTS },
])('secure --ci on $shape, one change at a time', { timeout: 0 }, ({ variants }) => {
  it.each(variants)('$change: Hardcoded Secret Detected at HIGH on $file:$line, exit 1', (v) => {
    const { code, report } = secure({ [v.file]: v.body });
    expect(highAndCritical(report)).toEqual([
      `AST-CRED-003 high ${v.file}:${v.line} Hardcoded Secret Detected`,
    ]);
    expect(code).toBe(1);
  });
});
