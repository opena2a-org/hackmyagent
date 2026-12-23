/**
 * The 27 source checks (LOG-002 and the 26 from AUTH-003 to AUDIT-004) and
 * the directories they leave out.
 *
 * `secure --include-dist` walked `dist/` with the other static checks, while
 * these 27 dropped every path under `dist/` or `build/` whatever the run asked
 * for. A nested file named exactly `.js` or `.ts` was never selected, because
 * `path.extname` gives such a name no extension. And nothing named a skipped
 * `build/` or hidden directory: the not-applicable reason said the tree held
 * no source.
 *
 *   (a) `includeDist` reads `dist/` and `build/`: LOG-002 fails at high on
 *       each, and `secure --include-dist` exits 1;
 *   (b) each other source check fails on its failing file under `dist/` as it
 *       does at the top level;
 *   (c) a nested file named exactly `.js` or `.ts` is read, by default;
 *   (d) a finding the checks give without those files is still given with
 *       them, at the same severity, whatever those files hold;
 *   (e) `coverage.skippedDirectories` names each `build/` and hidden directory
 *       that holds `.ts` or `.js` files, and the not-applicable reason names
 *       the directories that hold the source it did not read;
 *   (f) the text report and the help text say the same.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { ScanOptions } from '../../src/hardening/scanner';
import type { ScanResult } from '../../src/hardening/security-check';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

type Rec = NonNullable<ScanResult['allFindings']>[number];

const PROBE_PACKAGE = '{"name":"probe","version":"1.0.0"}\n';
const LOGS_PASSWORD = 'function login(password) { console.log(password); }\n';
const CLEAN = 'const answer = 42;\n';
/** Typed `api`, with no `.json` at the root: every source check applies. */
const API_PROJECT = { 'pyproject.toml': '[project]\nname = "probe-api"\ndependencies = ["fastapi"]\n' };

function project(files: Record<string, string>): string {
  const dir = tempDir('hma-source-dist-');
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}

function scan(dir: string, options: Partial<ScanOptions> = {}): Promise<ScanResult> {
  return new HardeningScanner().scan({ targetDir: dir, ...options });
}

function record(result: ScanResult, checkId: string): Rec | undefined {
  const hits = (result.allFindings ?? []).filter((f) => f.checkId === checkId);
  expect(hits.length, `${checkId} records`).toBeLessThanOrEqual(1);
  return hits[0];
}

const skipped = (result: ScanResult) =>
  [...(result.coverage?.skippedDirectories ?? [])].sort((a, b) => (a.path < b.path ? -1 : 1));

// Assembled here so this file carries no connection-string literal.
const CONNECTION = `const url = '${['postgres', '://'].join('')}localhost/app';\n`;

/** A hazard check fails on a file that holds `bad`. */
const HAZARDS: Array<{ checkId: string; severity: string; bad: string }> = [
  { checkId: 'NET-004', severity: 'medium', bad: "const routes = ['/debug'];\n" },
  { checkId: 'API-003', severity: 'high', bad: "const u = (req) => '/data?apiKey=' + req.query.k;\n" },
  { checkId: 'SEC-004', severity: 'critical', bad: CONNECTION },
  { checkId: 'IO-004', severity: 'high', bad: 'const get = (req) => readFile(req.params.name);\n' },
  { checkId: 'ENCRYPT-003', severity: 'high', bad: "const d = (s) => createHash('md5').update(s);\n" },
  { checkId: 'INJ-004', severity: 'critical', bad: 'const list = (dir) => exec(`ls ${dir}`);\n' },
];

/** A safeguard check passes on a file that holds `good`, and fails on `CLEAN`. */
const SAFEGUARDS: Array<{ checkId: string; severity: string; good: string }> = [
  { checkId: 'AUTH-003', severity: 'medium', good: 'httpOnly: true' },
  { checkId: 'PROC-004', severity: 'medium', good: 'try { f(); } catch {}' },
  { checkId: 'NET-003', severity: 'high', good: 'https' },
  { checkId: 'API-001', severity: 'low', good: '/api/v1' },
  { checkId: 'API-004', severity: 'medium', good: 'X-Frame-Options' },
  { checkId: 'INJ-001', severity: 'high', good: 'zod' },
  { checkId: 'INJ-002', severity: 'high', good: 'escapeHtml' },
  { checkId: 'INJ-003', severity: 'critical', good: 'knex' },
  { checkId: 'RATE-002', severity: 'low', good: 'backoff' },
  { checkId: 'RATE-003', severity: 'medium', good: 'timeout' },
  { checkId: 'RATE-004', severity: 'low', good: 'p-limit' },
  { checkId: 'SESSION-001', severity: 'high', good: 'sameSite' },
  { checkId: 'SESSION-002', severity: 'medium', good: 'maxAge' },
  { checkId: 'SESSION-004', severity: 'medium', good: 'keytar' },
  { checkId: 'ENCRYPT-001', severity: 'high', good: 'sodium' },
  { checkId: 'ENCRYPT-002', severity: 'critical', good: 'argon2' },
  { checkId: 'ENCRYPT-004', severity: 'high', good: 'https' },
  { checkId: 'AUDIT-001', severity: 'medium', good: 'winston' },
  { checkId: 'AUDIT-002', severity: 'low', good: 'maxFiles' },
  { checkId: 'AUDIT-004', severity: 'high', good: 'redact' },
];

describe('(a) includeDist reads dist/ and build/', () => {
  it.each([
    ['dist/index.js'], ['build/index.js'], ['packages/a/dist/lib/index.ts'], ['src/build/index.ts'], ['build/dist/index.js'],
  ])('LOG-002 fails at high on %s with it, and does not read it without', async (rel) => {
    const dir = project({ 'package.json': PROBE_PACKAGE, 'src/clean.ts': CLEAN, [rel]: LOGS_PASSWORD });
    const file = path.join(...rel.split('/'));
    expect(record(await scan(dir, { includeDist: true }), 'LOG-002')).toMatchObject({
      passed: false, severity: 'high', file, line: 1, details: { files: [file] },
    });
    expect(record(await scan(dir), 'LOG-002')).toMatchObject({ passed: true });
  });

  it('a file outside dist/ that matches is still the one cited', async () => {
    const dir = project({ 'package.json': PROBE_PACKAGE, 'dist/a.js': LOGS_PASSWORD, 'src/z.js': LOGS_PASSWORD });
    const src = path.join('src', 'z.js');
    expect(record(await scan(dir, { includeDist: true }), 'LOG-002')).toMatchObject({
      file: src, details: { files: [src, path.join('dist', 'a.js')] },
    });
  });

  it('node_modules and hidden directories under dist/ stay out', async () => {
    const dir = project({
      'package.json': PROBE_PACKAGE,
      'dist/index.js': CLEAN,
      'dist/node_modules/x/index.js': LOGS_PASSWORD,
      'dist/.cache/index.js': LOGS_PASSWORD,
    });
    const result = await scan(dir, { includeDist: true });
    expect(record(result, 'LOG-002')).toMatchObject({ passed: true });
    expect(skipped(result)).toEqual([{ path: 'dist/.cache', files: 1, reason: 'hidden directory' }]);
  });
});

describe('(b) each other source check judges the code under dist/', () => {
  it('covers the 26', () => {
    expect(new Set([...HAZARDS, ...SAFEGUARDS].map((c) => c.checkId)).size).toBe(26);
  });

  it.each(HAZARDS)('$checkId fails on dist/index.js', async ({ checkId, severity, bad }) => {
    const result = await scan(project({ ...API_PROJECT, 'dist/index.js': bad }), { includeDist: true });
    expect(record(result, checkId)).toMatchObject({ passed: false, severity });
  });

  it.each(HAZARDS)('$checkId fails on dist/index.js beside clean code under src/', async ({ checkId, severity, bad }) => {
    const dir = project({ ...API_PROJECT, 'src/a.js': CLEAN, 'dist/index.js': bad });
    expect(record(await scan(dir), checkId)).toMatchObject({ passed: true });
    expect(record(await scan(dir, { includeDist: true }), checkId)).toMatchObject({ passed: false, severity });
  });

  it.each(SAFEGUARDS)('$checkId fails without its safeguard and passes with it', async ({ checkId, severity, good }) => {
    const without = await scan(project({ ...API_PROJECT, 'dist/index.js': CLEAN }), { includeDist: true });
    expect(record(without, checkId)).toMatchObject({ passed: false, severity });
    const withIt = await scan(project({ ...API_PROJECT, 'dist/index.js': `// ${good}\n` }), { includeDist: true });
    expect(record(withIt, checkId)).toMatchObject({ passed: true });
  });

  it('INJ-004 passes on a safe call under dist/ beside code with no call', async () => {
    const dir = project({ ...API_PROJECT, 'src/a.js': CLEAN, 'dist/index.js': "const l = () => exec('ls');\n" });
    expect(record(await scan(dir, { includeDist: true }), 'INJ-004')).toMatchObject({ passed: true });
  });
});

describe('(c) a nested file whose name is only its extension', () => {
  it.each([['src/.js'], ['src/deep/.ts']])('LOG-002 fails at high on %s, by default', async (rel) => {
    const file = path.join(...rel.split('/'));
    const log = record(await scan(project({ 'package.json': PROBE_PACKAGE, [rel]: LOGS_PASSWORD })), 'LOG-002');
    expect(log).toMatchObject({ passed: false, severity: 'high', file, line: 1 });
  });

  it('with includeDist, dist/.js too', async () => {
    const dir = project({ 'package.json': PROBE_PACKAGE, 'dist/.js': LOGS_PASSWORD });
    expect(record(await scan(dir, { includeDist: true }), 'LOG-002')).toMatchObject({ passed: false, file: path.join('dist', '.js') });
  });
});

describe('(d) a finding given without those files is still given with them', () => {
  const everySafeguard = SAFEGUARDS.map((c) => `// ${c.good}\n`).join('') + "const l = () => execFile('ls'); exec('ls');\n";
  // `CLEAN` fails every safeguard check; the call fails INJ-004.
  const FAILING = { 'src/a.js': 'const list = (dir) => exec(`ls ${dir}`);\n' };
  const EXPECTED = [...SAFEGUARDS, HAZARDS.find((c) => c.checkId === 'INJ-004')!].map(({ checkId, severity }) => ({ checkId, severity }));

  const failing = (result: ScanResult) =>
    EXPECTED.filter(({ checkId, severity }) => {
      const rec = record(result, checkId);
      return rec?.passed === false && rec.severity === severity;
    });

  it.each([
    ['nothing else', {}, {}],
    ['a nested file named .js', { 'src/.js': everySafeguard }, {}],
    ['a nested file named .ts', { 'lib/.ts': everySafeguard }, {}],
    ['dist/ and includeDist', { 'dist/index.js': everySafeguard }, { includeDist: true }],
    ['build/ and includeDist', { 'build/index.js': everySafeguard }, { includeDist: true }],
    ['a skipped dist/, build/ and hidden directory', {
      'dist/index.js': everySafeguard, 'build/index.js': everySafeguard, '.x/index.js': everySafeguard,
    }, {}],
  ] as Array<[string, Record<string, string>, Partial<ScanOptions>]>)('%s', async (_name, files, options) => {
    expect(failing(await scan(project({ ...API_PROJECT, ...FAILING, ...files }), options))).toEqual(EXPECTED);
  });
});

describe('(e) what was left out is named', () => {
  const TREE = {
    'package.json': PROBE_PACKAGE,
    'src/clean.ts': CLEAN,
    'dist/index.js': CLEAN,
    'build/index.js': CLEAN,
    'build/style.css': 'a{}\n',
    '.cache/deep/index.ts': CLEAN,
    '.hidden/.js': CLEAN,
    // No .ts or .js file: the source checks had nothing to read there.
    '.github/workflows/ci.yml': 'on: push\n',
    'pkg/build/out.css': 'a{}\n',
  };

  it('build/ and hidden directories by default, beside dist/', async () => {
    expect(skipped(await scan(project(TREE)))).toEqual([
      { path: '.cache', files: 1, reason: 'hidden directory' },
      { path: '.hidden', files: 1, reason: 'hidden directory' },
      { path: 'build', files: 2, reason: 'build output' },
      { path: 'dist', files: 1 },
    ]);
  });

  it('hidden directories only, with includeDist', async () => {
    expect(skipped(await scan(project(TREE), { includeDist: true }))).toEqual([
      { path: '.cache', files: 1, reason: 'hidden directory' },
      { path: '.hidden', files: 1, reason: 'hidden directory' },
    ]);
  });

  it('a source file more than ten directories down in a hidden directory still names it', async () => {
    const deep = `.cache/${Array.from({ length: 14 }, (_, i) => `d${i}`).join('/')}/index.js`;
    expect(skipped(await scan(project({ 'package.json': PROBE_PACKAGE, [deep]: CLEAN })))).toEqual([
      { path: '.cache', files: 1, reason: 'hidden directory' },
    ]);
  });

  it.each([
    ['dist/index.js', 'dist/ (build output). secure --include-dist reads dist/ and build/.'],
    ['build/index.js', 'build/ (build output). secure --include-dist reads dist/ and build/.'],
    ['build/dist/index.js', 'build/ (build output). secure --include-dist reads dist/ and build/.'],
    ['.cache/index.ts', '.cache/ (hidden directory).'],
    ['node_modules/x/index.js', 'node_modules/ (installed dependencies).'],
    ['lib/__pycache__/index.js', 'lib/__pycache__/ (Python cache).'],
  ])('the reason names the directory that holds %s', async (rel, named) => {
    const result = await scan(project({ ...API_PROJECT, [rel]: CLEAN }));
    expect(record(result, 'LOG-002')?.notApplicable?.reason).toBe(
      `No .ts or .js files in the directories the source checks read. Not read, and holding such files: ${named}`,
    );
    expect(record(result, 'AUTH-003')?.notApplicable?.reason).toBe(
      `No .ts or .js files in the directories the source checks read and no .json files at the scanned root. Not read, and holding such files: ${named}`,
    );
  });

  it('a directory name in the reason is escaped, and a credential in it is redacted', async () => {
    const token = ['ghp', '_', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join('');
    const result = await scan(project({ 'package.json': PROBE_PACKAGE, [`.a\n${token}/index.js`]: CLEAN }));
    const log = record(result, 'LOG-002');
    expect(log?.notApplicable?.reason).toContain('(hidden directory)');
    expect(log?.notApplicable?.reason).not.toContain('\n');
    expect(log?.notApplicable?.reason).not.toContain(token);
    expect(log?.redactionStatus).toBe('applied');
  });
});

describe('(f) through the built CLI', () => {
  beforeAll(assertDistFresh);

  function cli(...args: string[]): { status: number | null; stdout: string } {
    const env: NodeJS.ProcessEnv = { ...process.env, HOME: tempDir('hma-source-dist-home-'), NO_COLOR: '1' };
    delete env.ANTHROPIC_API_KEY;
    const run = spawnSync(process.execPath, [BUILT_CLI, 'secure', ...args], { encoding: 'utf-8', env, timeout: 180_000 });
    return { status: run.status, stdout: run.stdout };
  }
  const FLAGS = ['--ci', '--no-registry', '--no-contribute', '--static-only'];

  it('secure --include-dist exits 1 with LOG-002 failing at high on dist/index.js; without the flag it exits 0', () => {
    const dir = project({ 'package.json': PROBE_PACKAGE, 'dist/index.js': LOGS_PASSWORD });
    const walked = cli(dir, ...FLAGS, '--json', '--include-dist');
    const log = (JSON.parse(walked.stdout) as ScanResult).findings.find((f) => f.checkId === 'LOG-002');
    expect(log).toMatchObject({ passed: false, severity: 'high', file: path.join('dist', 'index.js') });
    expect(walked.status).toBe(1);
    expect(cli(dir, ...FLAGS, '--json').status).toBe(0);
  });

  it('the text report names build/ and the hidden directory, and how to read each', () => {
    const dir = project({ 'package.json': PROBE_PACKAGE, 'build/index.js': CLEAN, '.cache/index.js': CLEAN });
    const text = cli(dir, ...FLAGS).stdout;
    expect(text).toMatch(/Not read by the source checks\s+build\/\s+\(1 file, build output\)/);
    expect(text).toMatch(/Not read by the source checks\s+\.cache\/\s+\(1 file, hidden directory\)/);
    expect(text).toMatch(/To read build\/ with them: .* secure --include-dist /);
    expect(text).toContain('give it to secure as the directory to scan');

    const walked = cli(dir, ...FLAGS, '--include-dist').stdout;
    expect(walked).not.toContain('build/');
    expect(walked).toMatch(/Not read by the source checks\s+\.cache\//);
  });

  it('the help text of --include-dist states what stays out', () => {
    const help = cli('--help').stdout.replace(/\s+/g, ' ');
    const from = help.indexOf('--include-dist Also walk');
    expect(from).toBeGreaterThan(-1);
    const option = help.slice(from, help.indexOf('left out that holds .ts or .js files', from));
    expect(option).toContain('dist/ and build/ with the source checks');
    expect(option).toContain(
      'With or without it the source checks do not read node_modules, __pycache__, hidden directories or anything more than 10 directories down',
    );
  });
});
