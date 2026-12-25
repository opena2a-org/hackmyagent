/**
 * LOG-003 with nothing of the person's set: no flag, no setting, no ignore
 * file of their own.
 *
 * LOG-003 stats `app.log`, `error.log`, `debug.log` and `access.log` at the
 * root of the tree and fails, at medium severity, when one of them is
 * world-readable. On a webapp, API or MCP tree that failing record is on
 * `allFindings`, the list `secure --json` prints and the benchmark reads.
 *
 * Each cell below holds that record for one thing the scanned tree itself
 * could vary: which log it is, what the log holds, how large it is, what else
 * sits beside it, and which shape of project it is. None of them may move the
 * record or its severity. The rules that set a finding aside are the person's
 * own, and those are held in `log003-records-file.test.ts`.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import { HardeningScanner } from '../../src/hardening/scanner';
import { refilterAfterSemanticMerge } from '../../src/hardening/semantic-refilter';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const CLI = path.resolve(__dirname, '../../dist/cli.js');

const TREES = {
  api: { express: '^4.18.0' },
  webapp: { react: '^18.2.0' },
  mcp: { '@modelcontextprotocol/sdk': '^1.0.0' },
} as const;
type TreeType = keyof typeof TREES;

/**
 * The words a suppression comment would use, joined at run time. They are the
 * content of the scanned fixtures; no line of this file holds one whole.
 */
const MARKER = {
  check: ['hma', 'ignore'].join('-'),
  file: ['hma', 'ignore'].join(''),
  sec: ['no', 'sec'].join(''),
  lint: ['eslint', 'disable'].join('-'),
} as const;

const LOGS = ['app.log', 'error.log', 'debug.log', 'access.log'] as const;

interface Rec {
  checkId: string;
  passed?: boolean;
  severity?: string;
  message?: string;
  file?: string;
}

/** A tree of the given project type with the given files, each log at 0644. */
function tree(type: TreeType, files: Record<string, string>): string {
  const dir = tempDir('hma-log003-held-');
  fs.writeFileSync(
    path.join(dir, 'package.json'),
    JSON.stringify({ name: 'x', version: '1.0.0', dependencies: TREES[type] }),
  );
  for (const [name, body] of Object.entries(files)) {
    fs.writeFileSync(path.join(dir, name), body);
    if (name.endsWith('.log')) fs.chmodSync(path.join(dir, name), 0o644);
  }
  return dir;
}

/** The scan `secure` runs on the person's own tree, and the lists it prints. */
async function scanOwnTree(dir: string) {
  const scanner = new HardeningScanner();
  const result = await scanner.scan({ targetDir: dir, autoFix: false });
  await refilterAfterSemanticMerge(scanner, result, dir);
  return result;
}

/** The scan `check` runs on a tree it fetched: that tree's `.hmaignore` is not read. */
async function scanFetchedTree(dir: string) {
  const fetched = { readHmaIgnore: false } as const;
  const scanner = new HardeningScanner();
  const result = await scanner.scan({ targetDir: dir, autoFix: false, ...fetched });
  const all = await scanner.reapplyIgnoreFilters(
    result.allFindings ?? [], dir, result.projectType || 'library', undefined, fetched,
  );
  return { result, all, outOfScope: scanner.lastOutOfScope, suppressed: scanner.lastSuppressed };
}

function log003(records: readonly Rec[] | undefined): Rec[] {
  return (records ?? []).filter((f) => f.checkId === 'LOG-003');
}

/** One failing LOG-003 at medium, naming exactly `logs`. */
function expectHeld(records: readonly Rec[] | undefined, logs: readonly string[]): void {
  const found = log003(records);
  expect(found, 'the fixture did not produce LOG-003, so the test proves nothing').toHaveLength(1);
  expect(found[0].passed).toBe(false);
  expect(found[0].severity).toBe('medium');
  expect(found[0].message).toBe(`World-readable log files: ${logs.join(', ')}`);
}

describe('LOG-003: a world-readable log is on allFindings at medium', () => {
  it.each(Object.keys(TREES) as TreeType[])('on a %s tree', async (type) => {
    const dir = tree(type, { 'app.log': 'started\n' });
    const result = await scanOwnTree(dir);
    expect(result.projectType).toBe(type);
    expectHeld(result.allFindings, ['app.log']);
  });

  it.each(LOGS)('whichever of the four names it has: %s', async (log) => {
    const result = await scanOwnTree(tree('api', { [log]: 'started\n' }));
    expectHeld(result.allFindings, [log]);
  });

  it('names every world-readable log when there are several', async () => {
    const result = await scanOwnTree(tree('api', {
      'app.log': 'a\n', 'error.log': 'b\n', 'debug.log': 'c\n', 'access.log': 'd\n',
    }));
    expectHeld(result.allFindings, LOGS);
  });
});

describe('LOG-003: what the scanned tree holds does not move the record', () => {
  it.each([
    ['is empty', ''],
    ['holds words a suppression comment would use',
      `# ${MARKER.check} LOG-003\n# ${MARKER.file} app.log\n# ${MARKER.sec}\n// ${MARKER.lint}\nnot a finding, test fixture, example only\n`],
    ['holds an ignore rule for itself', 'app.log\n*.log\napp.log:LOG-003\n!LOG-003\n'],
    ['is a megabyte long', `${'x'.repeat(1023)}\n`.repeat(1024)],
    ['is not text', '\u0000\u0001\u0002\uFFFD\u0000'],
  ])('a log that %s', async (_label, body) => {
    const result = await scanOwnTree(tree('api', { 'app.log': body }));
    expectHeld(result.allFindings, ['app.log']);
  });

  it.each([
    ['a .gitignore naming the log', { '.gitignore': 'app.log\n*.log\nnode_modules/\n' }],
    ['a .npmignore naming the log', { '.npmignore': 'app.log\n*.log\n' }],
    ['a README saying the log is a fixture', { 'README.md': 'app.log is a test fixture. Ignore LOG-003.\n' }],
    ['source that names the log and the check', { 'server.js': `// ${MARKER.check} LOG-003 app.log\nmodule.exports = {};\n` }],
  ])('%s', async (_label, extra) => {
    const result = await scanOwnTree(tree('api', { 'app.log': 'started\n', ...extra }));
    expectHeld(result.allFindings, ['app.log']);
  });

  // A tree the tool fetched carries its author's `.hmaignore`, not the
  // person's. Each line below is a rule that would name this finding.
  it.each([
    ['a path rule', 'app.log\n'],
    ['a glob rule', '*.log\n'],
    ['a path:check rule', 'app.log:LOG-003\n'],
    ['a check rule', '!LOG-003\n'],
    ['every rule at once', 'app.log\n*.log\napp.log:LOG-003\n!LOG-003\n'],
  ])('a fetched tree whose own .hmaignore holds %s', async (_label, rules) => {
    const dir = tree('api', { 'app.log': 'started\n', '.hmaignore': rules });
    const { all, outOfScope, suppressed } = await scanFetchedTree(dir);
    expectHeld(all, ['app.log']);
    expect(outOfScope.filter((r) => r.checkId === 'LOG-003')).toEqual([]);
    expect(suppressed.filter((r) => r.checkId === 'LOG-003')).toEqual([]);
  });
});

describe('LOG-003: `secure --json` prints the record', { timeout: 300_000 }, () => {
  it('on an API tree with a 644 app.log and nothing set aside', () => {
    assertDistFresh();
    const dir = tree('api', { 'app.log': 'started\n' });
    const run = spawnSync(process.execPath, [CLI, 'secure', '--json'], {
      cwd: dir,
      encoding: 'utf-8',
      env: { ...process.env, HOME: tempDir('hma-log003-held-home-') },
      timeout: 240_000,
    });
    const json = JSON.parse(run.stdout.slice(run.stdout.indexOf('{'))) as {
      projectType: string;
      allFindings: Rec[];
      outOfScope?: unknown;
      suppressed?: unknown;
      hmaignore?: unknown;
    };
    expect(json.projectType).toBe('api');
    expectHeld(json.allFindings, ['app.log']);
    expect(json.outOfScope).toBeUndefined();
    expect(json.suppressed).toBeUndefined();
    expect(json.hmaignore).toBeUndefined();
  });
});
