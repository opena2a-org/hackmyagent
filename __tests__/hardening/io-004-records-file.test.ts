/**
 * IO-004 (path traversal) names the file and line it matched.
 *
 * It used to fail with no `file`, and `scan()` keeps a failed finding only
 * when it carries one, so the match reached neither the report nor the score.
 *
 * Once it names its files, the person's own path rules apply to it. Three
 * routes can set it aside: an `.hmaignore` whole-path rule, an `.hmaignore`
 * `<path>:IO-004` rule, and the `ignorePaths` setting. Each has a cell where it
 * covers every match (a row says what was set aside, how many and by what) and
 * a cell where it covers one of two (IO-004 still fails on the other file, and
 * OASB-1 control 3.4, which maps to it, stays failed).
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { HardeningScanner, type ScanOptions } from '../../src/hardening/scanner';
import type { ScanResult } from '../../src/hardening/security-check';
import { generateBenchmarkReport } from '../../src/benchmarks/benchmark-report';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const FILES_JS = path.join('src', 'files.js');
const OTHER_JS = path.join('src', 'other.js');

/** `readFile` first appears on line 3 of `src/files.js` and on line 5 of `src/other.js`. */
const FILES_BODY = [
  "const fs = require('fs');",
  'module.exports = (req, res) => {',
  '  fs.readFile(req.params.name, (err, data) => res.send(data));',
  '};',
  '',
].join('\n');
const OTHER_BODY = [
  "const fs = require('fs');",
  '// Second handler.',
  'module.exports = (req, res) => {',
  '  const name = req.params.name;',
  '  fs.readFile(name, (err, data) => res.send(data));',
  '  fs.readFile(name, () => {});',
  '};',
  '',
].join('\n');

const ONE_MATCH = { 'src/files.js': FILES_BODY };
const TWO_MATCHES = { ...ONE_MATCH, 'src/other.js': OTHER_BODY };

function project(files: Record<string, string>, hmaignore?: string): string {
  const dir = tempDir('hma-io004-');
  // `express` types the tree as an API project, which IO- checks apply to.
  const all: Record<string, string> = {
    'package.json': JSON.stringify({ name: 'demo', version: '1.0.0', dependencies: { express: '4.19.2' } }),
    ...files,
    ...(hmaignore === undefined ? {} : { '.hmaignore': hmaignore }),
  };
  for (const [rel, body] of Object.entries(all)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), body);
  }
  return dir;
}

function scan(targetDir: string, options: Partial<ScanOptions> = {}): Promise<ScanResult> {
  return new HardeningScanner().scan({ targetDir, autoFix: false, ...options });
}

const failed = (result: ScanResult) =>
  result.findings.filter((f) => f.checkId === 'IO-004' && !f.passed);

const rows = (result: ScanResult) =>
  (result.outOfScope ?? [])
    .filter((r) => r.checkId === 'IO-004')
    .map(({ checkId, severity, count, suppressedBy }) => ({ checkId, severity, count, suppressedBy }));

/** What each `.hmaignore` rule set aside, as the disclosure states it. */
const excludedByRule = (result: ScanResult) =>
  (result.hmaignore?.rules ?? []).map((r) => ({
    rule: r.rule,
    files: (r.excluded ?? []).filter((e) => e.checkId === 'IO-004').map((e) => e.file),
  }));

/** Control 3.4 over the findings the run reports and the rows it set aside. */
function control34(result: ScanResult) {
  const report = generateBenchmarkReport(result.findings, 'L2', undefined, {
    rows: [...(result.suppressed ?? []), ...(result.outOfScope ?? [])],
  });
  return report.categories.flatMap((c) => c.controls).find((c) => c.controlId === '3.4');
}

/** `src/other.js` is the uncovered file: reported alone, with its own line. */
function expectOnlyOtherReported(result: ScanResult): void {
  const hits = failed(result);
  expect(hits).toHaveLength(1);
  expect(hits[0]).toMatchObject({ severity: 'high', file: OTHER_JS, line: 5, details: { files: [OTHER_JS] } });
  const control = control34(result);
  expect(control?.status).toBe('failed');
  expect(control?.failingRecords).toContainEqual({ checkId: 'IO-004', file: OTHER_JS, line: 5 });
}

describe('no rule', () => {
  it('IO-004 names the file and line that pass req.params to readFile', async () => {
    const result = await scan(project(ONE_MATCH));
    const hits = failed(result);
    expect(hits).toHaveLength(1);
    expect(hits[0]).toMatchObject({ severity: 'high', file: FILES_JS, line: 3 });
    expect(rows(result)).toEqual([]);
    expect(control34(result)?.status).toBe('failed');
  });

  it('two matching files: one finding, on the first file, listing both', async () => {
    const hits = failed(await scan(project(TWO_MATCHES)));
    expect(hits).toHaveLength(1);
    const files = hits[0].details?.files as string[];
    expect([...files].sort()).toEqual([FILES_JS, OTHER_JS]);
    expect(hits[0].file).toBe(files[0]);
    expect(hits[0].line).toBe(files[0] === FILES_JS ? 3 : 5);
  });

  it('a passing check names no file', async () => {
    const result = await scan(project({ 'src/files.js': `const path = require('path');\npath.resolve('.');\n${FILES_BODY}` }));
    const records = (result.allFindings ?? []).filter((f) => f.checkId === 'IO-004');
    expect(records).toHaveLength(1);
    expect(records[0].passed).toBe(true);
    expect(records[0].file).toBeUndefined();
    expect(records[0].line).toBeUndefined();
    expect(records[0].details).toBeUndefined();
  });
});

describe('a rule covering every match', () => {
  it('.hmaignore whole-path rule: the row names IO-004, the count and the rule', async () => {
    const result = await scan(project(TWO_MATCHES, 'src/\n'));
    expect(failed(result)).toEqual([]);
    expect(rows(result)).toEqual([{ checkId: 'IO-004', severity: 'high', count: 2, suppressedBy: 'hmaignore-path' }]);
    const [rule] = excludedByRule(result);
    expect(rule.rule).toBe('src/');
    expect([...rule.files].sort()).toEqual([FILES_JS, OTHER_JS]);
    // Set aside is not clean: the control is marked, never credited.
    expect(control34(result)).toMatchObject({ status: 'unverified', suppressed: { checkIds: ['IO-004'], findings: 2 } });
  });

  it('.hmaignore <path>:IO-004 rule: the row names IO-004, the count and the rule', async () => {
    const result = await scan(project(TWO_MATCHES, 'src/:IO-004 # reviewed\n'));
    expect(failed(result)).toEqual([]);
    expect(rows(result)).toEqual([{ checkId: 'IO-004', severity: 'high', count: 2, suppressedBy: 'hmaignore-path-check' }]);
    const [rule] = excludedByRule(result);
    expect(rule.rule).toBe('src/:IO-004 # reviewed');
    expect([...rule.files].sort()).toEqual([FILES_JS, OTHER_JS]);
    expect(control34(result)?.status).toBe('unverified');
  });

  it('ignorePaths setting: the row names IO-004, the count and the setting', async () => {
    const result = await scan(project(TWO_MATCHES), { ignorePaths: ['src/'] });
    expect(failed(result)).toEqual([]);
    expect(rows(result)).toEqual([{ checkId: 'IO-004', severity: 'high', count: 2, suppressedBy: 'ignorePaths' }]);
    expect(control34(result)?.status).toBe('unverified');
  });
});

describe('a rule covering one of two matches', () => {
  it('.hmaignore whole-path rule: IO-004 still fails on the other file', async () => {
    const result = await scan(project(TWO_MATCHES, 'src/files.js\n'));
    expectOnlyOtherReported(result);
    expect(rows(result)).toEqual([{ checkId: 'IO-004', severity: 'high', count: 1, suppressedBy: 'hmaignore-path' }]);
    expect(excludedByRule(result)).toEqual([{ rule: 'src/files.js', files: [FILES_JS] }]);
  });

  it('.hmaignore <path>:IO-004 rule: IO-004 still fails on the other file', async () => {
    const result = await scan(project(TWO_MATCHES, 'src/files.js:IO-004 # reviewed\n'));
    expectOnlyOtherReported(result);
    expect(rows(result)).toEqual([{ checkId: 'IO-004', severity: 'high', count: 1, suppressedBy: 'hmaignore-path-check' }]);
    expect(excludedByRule(result)).toEqual([{ rule: 'src/files.js:IO-004 # reviewed', files: [FILES_JS] }]);
  });

  it('ignorePaths setting: IO-004 still fails on the other file', async () => {
    const result = await scan(project(TWO_MATCHES), { ignorePaths: ['src/files.js'] });
    expectOnlyOtherReported(result);
    expect(rows(result)).toEqual([{ checkId: 'IO-004', severity: 'high', count: 1, suppressedBy: 'ignorePaths' }]);
  });
});

describe('what is not a path rule of the person who runs the scan', () => {
  it('an .hmaignore the scan was told not to read sets nothing aside', async () => {
    const result = await scan(project(ONE_MATCH, 'src/\n'), { readHmaIgnore: false });
    expect(failed(result).map((f) => [f.file, f.line])).toEqual([[FILES_JS, 3]]);
    expect(rows(result)).toEqual([]);
  });

  it('--ignore IO-004 beside a path rule is one suppressed finding, still scored', async () => {
    const result = await scan(project(TWO_MATCHES, 'src/files.js\n'), { ignore: ['IO-004'] });
    expect(failed(result)).toEqual([]);
    expect(rows(result)).toEqual([]);
    expect((result.suppressed ?? []).filter((r) => r.checkId === 'IO-004')).toMatchObject([
      { count: 1, suppressedBy: 'ignore-flag' },
    ]);
  });
});

describe('the built CLI', () => {
  beforeAll(assertDistFresh);

  function secure(dir: string, ...args: string[]) {
    const env: NodeJS.ProcessEnv = { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: tempDir('hma-io004-home-') };
    delete env.ANTHROPIC_API_KEY;
    const run = spawnSync(process.execPath, [BUILT_CLI, 'secure', dir, '--static-only', '--json', ...args], {
      encoding: 'utf8', env, timeout: 180_000, maxBuffer: 64 * 1024 * 1024,
    });
    return JSON.parse(run.stdout.slice(run.stdout.indexOf('{')));
  }

  it('secure --json carries the row for the covered file and the finding for the other', () => {
    const doc = secure(project(TWO_MATCHES, 'src/files.js:IO-004 # reviewed\n')) as ScanResult;
    expect(failed(doc)).toMatchObject([{ file: OTHER_JS, line: 5 }]);
    expect(rows(doc)).toEqual([{ checkId: 'IO-004', severity: 'high', count: 1, suppressedBy: 'hmaignore-path-check' }]);
  }, 200_000);
});
