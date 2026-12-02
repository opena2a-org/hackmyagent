/**
 * `secure --include-dist` and the 27 source checks (LOG-002 through
 * AUDIT-004).
 *
 * The flag walked `dist/` for the other static checks, but the source checks'
 * selection (`sourceCheckFiles`) dropped every path under `dist/` whatever it
 * said, so on an extracted package LOG-002 stayed not applicable over a
 * `console.log(password)` in `dist/index.js`. The same selection also left
 * out `build/` and hidden directories without naming them, and passed over a
 * file named exactly `.js` or `.ts`, which `path.extname` reads as having no
 * extension.
 *
 * The cells:
 *   - with `includeDist`, LOG-002 fails on `dist/index.js` (scanner and CLI,
 *     where the exit code is 1); without it, the same tree is the control:
 *     not applicable, with a reason that names `dist/` and the flag;
 *   - `build/` and hidden directories are named in
 *     `coverage.skippedDirectories`, each with its reason, with and without
 *     `includeDist`, and the not-applicable reason names them;
 *   - a file named exactly `.js` or `.ts` below the root is read.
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

const PACKAGE = JSON.stringify({ name: 'pkg-dist', version: '1.0.0', main: 'dist/index.js' }) + '\n';
const LOGS_PASSWORD = 'function login(password) { console.log(password); }\nmodule.exports = { login };\n';

const SOURCE_SUBJECT = 'source files (.ts, .js)';
const REASON_DEFAULT =
  'No .ts or .js files in the scanned tree outside node_modules/, __pycache__/, build/, dist/ and hidden directories ' +
  '(dist/ is read with --include-dist), so there is no source to inspect.';
const REASON_WITH_DIST =
  'No .ts or .js files in the scanned tree outside node_modules/, __pycache__/, build/ and hidden directories, so there is no source to inspect.';

function project(files: Record<string, string>): string {
  const dir = tempDir('hma-dist-source-');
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

const byPath = <T extends { path: string }>(xs: T[] | undefined): T[] =>
  [...(xs ?? [])].sort((a, b) => a.path.localeCompare(b.path));

describe('the source checks and dist/', () => {
  it('with includeDist, LOG-002 fails at high on dist/index.js', async () => {
    const dir = project({ 'package.json': PACKAGE, 'dist/index.js': LOGS_PASSWORD });
    const result = await scan(dir, { includeDist: true });
    const log = record(result, 'LOG-002');
    expect(log).toMatchObject({ passed: false, severity: 'high', file: path.join('dist', 'index.js'), line: 1 });
    expect(log?.notApplicable).toBeUndefined();
    expect(log?.details).toEqual({ files: [path.join('dist', 'index.js')] });
    expect(result.coverage?.skippedDirectories).toBeUndefined();
  });

  it('without it, the same tree: LOG-002 is not applicable, its reason names dist/ and the flag, and dist/ is named as skipped', async () => {
    const dir = project({ 'package.json': PACKAGE, 'dist/index.js': LOGS_PASSWORD });
    const result = await scan(dir);
    const log = record(result, 'LOG-002');
    expect(log?.notApplicable).toEqual({ subject: SOURCE_SUBJECT, reason: REASON_DEFAULT });
    expect(log?.passed).toBeUndefined();
    expect(result.coverage?.skippedDirectories).toEqual([{ path: 'dist', files: 1 }]);
  });

  it('with includeDist and no source anywhere it reads, the reason no longer names dist/', async () => {
    const dir = project({ 'package.json': PACKAGE, 'dist/README.md': '# notes\n' });
    const log = record(await scan(dir, { includeDist: true }), 'LOG-002');
    expect(log?.notApplicable).toEqual({ subject: SOURCE_SUBJECT, reason: REASON_WITH_DIST });
  });

  it('a site that also reads .json gives the same directories in its reason', async () => {
    const dir = project({ 'pyproject.toml': '[project]\nname = "probe-api"\ndependencies = ["fastapi"]\n' });
    expect(record(await scan(dir), 'AUTH-003')?.notApplicable).toEqual({
      subject: 'source or config files (.ts, .js, .json)',
      reason:
        'No .ts or .js files in the scanned tree outside node_modules/, __pycache__/, build/, dist/ and hidden directories ' +
        '(dist/ is read with --include-dist), and no .json files at the scanned root, so there is nothing to inspect.',
    });
  });
});

describe('build/ and hidden directories are named in coverage.skippedDirectories', () => {
  const TREE = {
    'package.json': PACKAGE,
    'build/index.js': LOGS_PASSWORD,
    'build/lib/util.js': 'module.exports = {};\n',
    '.cache/index.js': LOGS_PASSWORD,
    'packages/a/build/index.js': LOGS_PASSWORD,
    'packages/a/.hidden/index.js': LOGS_PASSWORD,
    'dist/index.js': LOGS_PASSWORD,
  };

  it('by default: each with its file count and reason, beside the dist/ record', async () => {
    const result = await scan(project(TREE));
    expect(byPath(result.coverage?.skippedDirectories)).toEqual([
      { path: '.cache', files: 1, reason: 'hidden directory, not searched for source' },
      { path: 'build', files: 2, reason: 'build output, not read by the source checks' },
      { path: 'dist', files: 1 },
      { path: 'packages/a/.hidden', files: 1, reason: 'hidden directory, not searched for source' },
      { path: 'packages/a/build', files: 1, reason: 'build output, not read by the source checks' },
    ]);
    expect(record(result, 'LOG-002')?.notApplicable).toEqual({ subject: SOURCE_SUBJECT, reason: REASON_DEFAULT });
  });

  it('with includeDist: still named, and a build/ inside the walked dist/ is named too', async () => {
    const result = await scan(project({ ...TREE, 'dist/build/x.js': 'module.exports = 1;\n' }), { includeDist: true });
    expect(byPath(result.coverage?.skippedDirectories)).toEqual([
      { path: '.cache', files: 1, reason: 'hidden directory, not searched for source' },
      { path: 'build', files: 2, reason: 'build output, not read by the source checks' },
      { path: 'dist/build', files: 1, reason: 'build output, not read by the source checks' },
      { path: 'packages/a/.hidden', files: 1, reason: 'hidden directory, not searched for source' },
      { path: 'packages/a/build', files: 1, reason: 'build output, not read by the source checks' },
    ]);
    expect(record(result, 'LOG-002')).toMatchObject({ passed: false, file: path.join('dist', 'index.js') });
  });

  it('a dist/ under build/ is still named as a dist/', async () => {
    const result = await scan(project({ 'package.json': PACKAGE, 'build/dist/index.js': LOGS_PASSWORD }));
    expect(byPath(result.coverage?.skippedDirectories)).toEqual([
      { path: 'build', files: 1, reason: 'build output, not read by the source checks' },
      { path: 'build/dist', files: 1 },
    ]);
  });

  it('a path the ignore rules exclude is not named', async () => {
    const result = await scan(project(TREE), { ignorePaths: ['build', '.cache', 'packages'] });
    expect(result.coverage?.skippedDirectories).toEqual([{ path: 'dist', files: 1 }]);
  });
});

describe('a file named exactly .js or .ts', () => {
  it.each(['.js', '.ts'])('LOG-002 fails on src/%s', async (name) => {
    const dir = project({ 'package.json': PACKAGE, [path.join('src', name)]: LOGS_PASSWORD });
    const log = record(await scan(dir), 'LOG-002');
    expect(log).toMatchObject({ passed: false, severity: 'high', file: path.join('src', name), line: 1 });
  });

  it('at the top level it is read, as it was', async () => {
    const log = record(await scan(project({ 'package.json': PACKAGE, '.js': LOGS_PASSWORD })), 'LOG-002');
    expect(log).toMatchObject({ passed: false, severity: 'high', file: '.js' });
  });
});

describe('secure --include-dist through the built CLI', () => {
  beforeAll(assertDistFresh);

  function secure(dir: string, extra: string[]): { status: number | null; stdout: string } {
    const env: NodeJS.ProcessEnv = { ...process.env, HOME: tempDir('hma-dist-source-home-'), NO_COLOR: '1' };
    delete env.ANTHROPIC_API_KEY;
    const run = spawnSync(
      process.execPath,
      [BUILT_CLI, 'secure', dir, '--ci', '--no-registry', '--no-contribute', '--static-only', ...extra],
      { encoding: 'utf-8', env, timeout: 180_000, maxBuffer: 64 * 1024 * 1024 },
    );
    return { status: run.status, stdout: `${run.stdout ?? ''}${run.stderr ?? ''}` };
  }

  it('exits 1 with LOG-002 failing on dist/index.js', () => {
    const dir = project({ 'package.json': PACKAGE, 'dist/index.js': LOGS_PASSWORD });
    const { status, stdout } = secure(dir, ['--include-dist', '--json']);
    const report = JSON.parse(stdout.slice(stdout.indexOf('{'))) as ScanResult;
    const log = (report.allFindings ?? []).find((f) => f.checkId === 'LOG-002');
    expect(log).toMatchObject({ passed: false, severity: 'high', file: path.join('dist', 'index.js') });
    expect(status).toBe(1);
  });

  it('the text report names a skipped build/ with its reason, and offers --include-dist only for a dist/', () => {
    const buildOnly = secure(project({ 'package.json': PACKAGE, 'build/index.js': 'module.exports = 1;\n' }), []).stdout;
    expect(buildOnly).toMatch(/Not walked\s+build\/\s+\(1 file, build output, not read by the source checks\)/);
    expect(buildOnly).not.toContain('secure --include-dist');

    const withDist = secure(
      project({ 'package.json': PACKAGE, 'build/index.js': 'module.exports = 1;\n', 'dist/index.js': 'module.exports = 2;\n' }),
      [],
    ).stdout;
    expect(withDist).toMatch(/Not walked\s+dist\/\s+\(1 file, build output\)/);
    expect(withDist).toContain('secure --include-dist');
  });
});
