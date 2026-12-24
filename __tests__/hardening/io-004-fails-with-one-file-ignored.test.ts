/**
 * IO-004 (path traversal) fails when a source file holds `req.params` and a
 * `readFile` call with no `path.normalize` or `path.resolve`, and OASB-1
 * control 3.4 (URL and Resource Validation) maps to it.
 *
 * These tests hold that verdict on an API project with one such file, with
 * two, and with two while a path rule of the person running the scan names
 * one of them: the check still fails at high and control 3.4 is still
 * `failed`, whichever of the two files the rule names and whichever way the
 * rule is given (`.hmaignore` or the `ignorePaths` setting).
 *
 * Every file here also holds the word `https`, so NET-003, the other check
 * of control 3.4, passes and the control's status is IO-004's alone.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { ScanOptions, ScanResult } from '../../src/hardening/security-check';
import { generateBenchmarkReport } from '../../src/benchmarks/benchmark-report';
import { tempDir } from '../helpers/temp-dir';

const API_PACKAGE = JSON.stringify({ name: 'probe-api', version: '1.0.0', dependencies: { express: '4.19.2' } });

/** A handler that passes a request parameter to `readFile`. */
const serves = (route: string): string => [
  "const { readFile } = require('node:fs/promises');",
  "const base = 'https://files.example.com';",
  `module.exports = (app) => app.get('/${route}/:name', async (req, res) => {`,
  '  res.send(await readFile(req.params.name));',
  '});',
  '',
].join('\n');

const FIRST = path.join('src', 'a-download.js');
const SECOND = path.join('src', 'b-export.js');

function project(files: Record<string, string>): string {
  const dir = tempDir('hma-io-004-');
  for (const [rel, content] of Object.entries({ 'package.json': API_PACKAGE, ...files })) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}

function scan(dir: string, options: Partial<ScanOptions> = {}): Promise<ScanResult> {
  return new HardeningScanner().scan({ targetDir: dir, autoFix: false, ...options });
}

/** The status the benchmark gives control 3.4, read the way `secure -b oasb-1` reads it. */
function control34(result: ScanResult): string {
  const report = generateBenchmarkReport(result.allFindings || result.findings, 'L1', undefined, {
    rows: [...(result.suppressed ?? []), ...(result.outOfScope ?? [])],
    ignored: [],
  });
  const found = report.categories.flatMap((c) => c.controls).find((c) => c.controlId === '3.4');
  if (!found) throw new Error('control 3.4 not in report');
  return found.status;
}

function expectStillFailed(result: ScanResult): void {
  const records = (result.allFindings ?? []).filter((f) => f.checkId === 'IO-004');
  expect(records).toHaveLength(1);
  expect(records[0]).toMatchObject({ passed: false, severity: 'high' });
  expect(records[0].notApplicable).toBeUndefined();
  // NET-003 passes, so nothing but IO-004 decides the control.
  expect((result.allFindings ?? []).filter((f) => f.checkId === 'NET-003').map((f) => f.passed)).toEqual([true]);
  expect(control34(result)).toBe('failed');
}

describe('IO-004 and OASB-1 control 3.4 on files that pass req.params to readFile', () => {
  it('one such file, nothing set aside: IO-004 fails at high and control 3.4 is failed', async () => {
    expectStillFailed(await scan(project({ [FIRST]: serves('download') })));
  });

  it('two such files, nothing set aside: IO-004 fails at high and control 3.4 is failed', async () => {
    expectStillFailed(await scan(project({ [FIRST]: serves('download'), [SECOND]: serves('export') })));
  });

  it.each([
    ['the first', FIRST],
    ['the second', SECOND],
  ])('two such files, .hmaignore names %s: IO-004 still fails at high and control 3.4 is still failed', async (_which, ignored) => {
    const dir = project({
      [FIRST]: serves('download'),
      [SECOND]: serves('export'),
      '.hmaignore': `${ignored.split(path.sep).join('/')}\n`,
    });
    expectStillFailed(await scan(dir));
  });

  it.each([
    ['the first', FIRST],
    ['the second', SECOND],
  ])('two such files, ignorePaths names %s: IO-004 still fails at high and control 3.4 is still failed', async (_which, ignored) => {
    const dir = project({ [FIRST]: serves('download'), [SECOND]: serves('export') });
    expectStillFailed(await scan(dir, { ignorePaths: [ignored.split(path.sep).join('/')] }));
  });

  it('one such file at the top level and one under src/, .hmaignore names the top-level one: both verdicts hold', async () => {
    const dir = project({
      'download.js': serves('download'),
      [SECOND]: serves('export'),
      '.hmaignore': 'download.js\n',
    });
    expectStillFailed(await scan(dir));
  });

  it('two such files, .hmaignore names a directory holding the first: both verdicts hold', async () => {
    const dir = project({
      [path.join('examples', 'download.js')]: serves('download'),
      [SECOND]: serves('export'),
      '.hmaignore': 'examples/\n',
    });
    expectStillFailed(await scan(dir));
  });
});
