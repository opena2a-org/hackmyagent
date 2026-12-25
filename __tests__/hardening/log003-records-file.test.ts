/**
 * #426 — LOG-003 names the log it measured.
 *
 * LOG-003 stats `app.log`, `error.log`, `debug.log` and `access.log` and fails
 * when one is world-readable. The failing finding carries the first
 * world-readable log in `file` and all of them in `details.files`, and
 * `findings` and the score are built from the failed findings that name a
 * file. Three groups of cells:
 *
 *  - the finding is in `findings`, with its file, and in the score;
 *  - a finding that names files takes part in the ignore entries of the
 *    person who runs the scan. One cell per kind of entry, and each holds what
 *    the result says was set aside: the check, the count, and the entry;
 *  - an entry that covers only some of the logs leaves the finding on the rest.
 *
 * The record with nothing set aside is held in
 * `log003-world-readable-log-held.test.ts`.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { ScanOptions } from '../../src/hardening/scanner';
import { refilterAfterSemanticMerge } from '../../src/hardening/semantic-refilter';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const CLI = path.resolve(__dirname, '../../dist/cli.js');

const TREES = {
  api: { express: '^4.18.0' },
  webapp: { react: '^18.2.0' },
  mcp: { '@modelcontextprotocol/sdk': '^1.0.0' },
  library: undefined,
} as const;
type TreeType = keyof typeof TREES;

interface Rec {
  checkId: string;
  passed?: boolean;
  severity?: string;
  message?: string;
  file?: string;
  details?: { files?: string[] };
}

/**
 * A tree of the given project type. `logs` maps a log name to its mode;
 * `hmaignore`, when given, is the person's own ignore file at its root.
 */
function tree(type: TreeType, logs: Record<string, number>, hmaignore?: string): string {
  const dir = tempDir('hma-log003-file-');
  const deps = TREES[type];
  fs.writeFileSync(
    path.join(dir, 'package.json'),
    JSON.stringify({ name: 'x', version: '1.0.0', ...(deps ? { dependencies: deps } : {}) }),
  );
  for (const [name, mode] of Object.entries(logs)) {
    fs.writeFileSync(path.join(dir, name), 'started\n');
    fs.chmodSync(path.join(dir, name), mode);
  }
  if (hmaignore !== undefined) fs.writeFileSync(path.join(dir, '.hmaignore'), hmaignore);
  return dir;
}

/** The scan `secure` runs on the person's own tree, and the lists it prints. */
async function scanOwnTree(dir: string) {
  const scanner = new HardeningScanner();
  const result = await scanner.scan({ targetDir: dir, autoFix: false });
  await refilterAfterSemanticMerge(scanner, result, dir);
  return result;
}

/** `scan()` as a caller that passes its own settings gets it. */
async function scanWith(dir: string, options: Partial<ScanOptions>) {
  return new HardeningScanner().scan({ targetDir: dir, autoFix: false, ...options });
}

function log003(records: readonly Rec[] | undefined): Rec[] {
  return (records ?? []).filter((f) => f.checkId === 'LOG-003');
}

const LOG003_ROW = {
  checkId: 'LOG-003',
  name: 'Log File Permissions',
  category: 'logging',
  severity: 'medium',
  count: 1,
};

describe('#426 LOG-003 records the log it measured', () => {
  it.each(['api', 'webapp', 'mcp'] as const)(
    'a 644 app.log on a %s tree is in findings with file app.log, at medium',
    async (type) => {
      const result = await scanOwnTree(tree(type, { 'app.log': 0o644 }));
      expect(result.projectType).toBe(type);
      const found = log003(result.findings);
      expect(found).toHaveLength(1);
      expect(found[0].passed).toBe(false);
      expect(found[0].severity).toBe('medium');
      expect(found[0].file).toBe('app.log');
      expect(found[0].details?.files).toEqual(['app.log']);
      expect(found[0].message).toBe('World-readable log files: app.log');
      // The same record, not a second one, on the other list.
      expect(log003(result.allFindings)).toHaveLength(1);
      expect(log003(result.allFindings)[0].file).toBe('app.log');
    },
  );

  it.each(['app.log', 'error.log', 'debug.log', 'access.log'])(
    'names %s when that is the world-readable one',
    async (log) => {
      const result = await scanOwnTree(tree('api', { [log]: 0o644 }));
      expect(log003(result.findings)[0]?.file).toBe(log);
      expect(log003(result.findings)[0]?.details?.files).toEqual([log]);
    },
  );

  it('lists every world-readable log, and only those', async () => {
    const result = await scanOwnTree(tree('api', {
      'app.log': 0o600, 'error.log': 0o644, 'debug.log': 0o640, 'access.log': 0o604,
    }));
    const found = log003(result.findings);
    expect(found).toHaveLength(1);
    expect(found[0].file).toBe('error.log');
    expect(found[0].details?.files).toEqual(['error.log', 'access.log']);
    expect(found[0].message).toBe('World-readable log files: error.log, access.log');
  });

  it('lowers the score by what a medium finding costs', async () => {
    const closed = await scanOwnTree(tree('api', { 'app.log': 0o600 }));
    const open = await scanOwnTree(tree('api', { 'app.log': 0o644 }));
    expect(log003(closed.findings)).toEqual([]);
    expect(open.score).toBeLessThan(closed.score);
    expect(open.score).toBeLessThan(100);
  });

  // Evidence is recorded only when there is evidence.
  it.each([
    ['no log at all', {}],
    ['a log that is not world-readable', { 'app.log': 0o600 }],
  ])('a passing LOG-003 names no file: %s', async (_label, logs) => {
    const result = await scanOwnTree(tree('api', logs));
    const all = log003(result.allFindings);
    expect(all).toHaveLength(1);
    expect(all[0].passed).toBe(true);
    expect(all[0].file).toBeUndefined();
    expect(all[0].details).toBeUndefined();
    expect(log003(result.findings)).toEqual([]);
  });

  // The scope of the LOG- group is as it was. On a library tree the record on
  // `allFindings` carries its file, and the run's coverage names the check.
  it('on a library tree the record on allFindings carries its file and coverage names the check', async () => {
    const result = await scanOwnTree(tree('library', { 'app.log': 0o644 }));
    expect(result.projectType).toBe('library');
    const all = log003(result.allFindings);
    expect(all).toHaveLength(1);
    expect(all[0].passed).toBe(false);
    expect(all[0].severity).toBe('medium');
    expect(all[0].file).toBe('app.log');
    expect(result.coverage?.suppressedFailures).toContainEqual({
      checkId: 'LOG-003', name: 'Log File Permissions', category: 'logging', severity: 'medium',
    });
  });
});

describe('#426 LOG-003 and the person\'s own ignore entries', () => {
  // --- entries that cover every world-readable log: set aside, and said so ---

  it.each([
    ['one log, one path rule', { 'app.log': 0o644 }, 'app.log\n', 1],
    ['two logs, a path rule for each', { 'app.log': 0o644, 'error.log': 0o644 }, 'app.log\nerror.log\n', 1],
    ['four logs, a path rule for each',
      { 'app.log': 0o644, 'error.log': 0o644, 'debug.log': 0o644, 'access.log': 0o644 },
      'app.log\nerror.log\ndebug.log\naccess.log\n', 1],
  ])('.hmaignore path rules covering every world-readable log (%s) put it out of scope and say so',
    async (_label, logs, rules, attributedLine) => {
      const bare = await scanOwnTree(tree('api', logs));
      const result = await scanOwnTree(tree('api', logs, rules));

      expect(log003(result.findings)).toEqual([]);
      expect(log003(result.allFindings)).toEqual([]);
      // What was set aside, how many, and by which kind of entry.
      expect(result.outOfScope).toEqual([{ ...LOG003_ROW, suppressedBy: 'hmaignore-path' }]);
      expect(result.suppressed).toBeUndefined();
      // Which entry: the rule on the line that names the finding's file.
      const ruleRows = result.hmaignore?.rules ?? [];
      expect(ruleRows).toHaveLength(Object.keys(logs).length);
      for (const row of ruleRows) {
        expect(row.channel).toBe('hmaignore-path');
        expect(row.matched).toBe(row.line === attributedLine ? 1 : 0);
      }
      expect(ruleRows.reduce((n, r) => n + r.matched, 0)).toBe(1);
      // Out of scope is not scored: the score is the tree's without the log.
      expect(result.score).toBeGreaterThan(bare.score);
    });

  it('.hmaignore path:check rules covering every world-readable log put it out of scope and say so', async () => {
    const logs = { 'app.log': 0o644, 'error.log': 0o644 };
    const result = await scanOwnTree(tree('api', logs, 'app.log:LOG-003 # rotated nightly\nerror.log:LOG-003 # rotated nightly\n'));

    expect(log003(result.findings)).toEqual([]);
    expect(log003(result.allFindings)).toEqual([]);
    expect(result.outOfScope).toEqual([{ ...LOG003_ROW, suppressedBy: 'hmaignore-path-check' }]);
    expect(result.suppressed).toBeUndefined();
    expect(result.hmaignore?.rules).toMatchObject([
      { line: 1, channel: 'hmaignore-path-check', path: 'app.log', checkId: 'LOG-003', matched: 1 },
      { line: 2, channel: 'hmaignore-path-check', path: 'error.log', checkId: 'LOG-003', matched: 0 },
    ]);
  });

  it('a path rule for one log and a path:check rule for the other cover both, and the result names the second', async () => {
    const logs = { 'app.log': 0o644, 'error.log': 0o644 };
    const result = await scanOwnTree(tree('api', logs, 'app.log\nerror.log:LOG-003 # rotated nightly\n'));

    expect(log003(result.findings)).toEqual([]);
    expect(log003(result.allFindings)).toEqual([]);
    expect(result.outOfScope).toEqual([{ ...LOG003_ROW, suppressedBy: 'hmaignore-path-check' }]);
    expect(result.hmaignore?.rules).toMatchObject([
      { line: 1, channel: 'hmaignore-path', path: 'app.log', matched: 0 },
      { line: 2, channel: 'hmaignore-path-check', path: 'error.log', checkId: 'LOG-003', matched: 1 },
    ]);
  });

  it('the ignorePaths setting covering every world-readable log puts it out of scope and says so', async () => {
    const logs = { 'app.log': 0o644, 'error.log': 0o644 };
    const result = await scanWith(tree('api', logs), { ignorePaths: ['app.log', 'error.log'] });

    expect(log003(result.findings)).toEqual([]);
    expect(result.outOfScope).toEqual([{ ...LOG003_ROW, suppressedBy: 'hmaignore-path' }]);
    expect(result.suppressed).toBeUndefined();
  });

  // --- entries that name the check: left out of the list, still scored ---

  it('an .hmaignore check rule leaves it out of the list, keeps it in the score, and says so', async () => {
    const bare = await scanOwnTree(tree('api', { 'app.log': 0o644 }));
    const result = await scanOwnTree(tree('api', { 'app.log': 0o644 }, '!LOG-003\n'));

    expect(log003(result.findings)).toEqual([]);
    expect(result.suppressed).toEqual([{ ...LOG003_ROW, suppressedBy: 'hmaignore-check' }]);
    expect(result.outOfScope).toBeUndefined();
    expect(result.hmaignore?.rules).toMatchObject([
      { line: 1, rule: '!LOG-003', channel: 'hmaignore-check', matched: 1 },
    ]);
    expect(result.score).toBe(bare.score);
  });

  it('the ignore setting for the check leaves it out of the list, keeps it in the score, and says so', async () => {
    const bare = await scanOwnTree(tree('api', { 'app.log': 0o644 }));
    const result = await scanWith(tree('api', { 'app.log': 0o644 }), { ignore: ['LOG-003'] });

    expect(log003(result.findings)).toEqual([]);
    expect(result.suppressed).toEqual([{ ...LOG003_ROW, suppressedBy: 'ignore-flag' }]);
    expect(result.ignored).toEqual(['LOG-003']);
    expect(result.outOfScope).toBeUndefined();
    expect(result.score).toBe(bare.score);
  });

  // --- entries that cover only some of the logs: the finding stays ---

  it.each([
    ['a path rule', 'app.log\n', 'hmaignore-path'],
    ['a path:check rule', 'app.log:LOG-003 # rotated nightly\n', 'hmaignore-path-check'],
  ])('%s for one of two world-readable logs leaves the finding on the other, at the same score',
    async (_label, rules, channel) => {
      const logs = { 'app.log': 0o644, 'error.log': 0o644 };
      const bare = await scanOwnTree(tree('api', logs));
      const result = await scanOwnTree(tree('api', logs, rules));

      const found = log003(result.findings);
      expect(found, 'the finding for the world-readable error.log').toHaveLength(1);
      expect(found[0].passed).toBe(false);
      expect(found[0].severity).toBe('medium');
      expect(found[0].details?.files).toContain('error.log');
      expect(log003(result.allFindings)).toHaveLength(1);
      expect(result.outOfScope).toBeUndefined();
      expect(result.suppressed).toBeUndefined();
      expect(result.hmaignore?.rules).toMatchObject([{ line: 1, channel, matched: 0 }]);
      expect(result.score).toBe(bare.score);
    });

  it('a path rule for one of two logs stops naming that log and names the other', async () => {
    const logs = { 'app.log': 0o644, 'error.log': 0o644 };
    const result = await scanOwnTree(tree('api', logs, 'app.log\n'));
    const found = log003(result.findings);
    expect(found[0].file).toBe('error.log');
    expect(found[0].details?.files).toEqual(['error.log']);
  });

  it.each([
    ['a path rule for a log that is not world-readable', { 'app.log': 0o644, 'error.log': 0o600 }, 'error.log\n'],
    ['a path rule for another file', { 'app.log': 0o644 }, 'server.js\nlogs/\n'],
    ['a path:check rule for another check', { 'app.log': 0o644 }, 'app.log:PERM-001 # not a secret\n'],
    ['a path rule that expired', { 'app.log': 0o644 }, 'app.log expires:2000-01-01\n'],
    ['a path:check rule that expired', { 'app.log': 0o644 }, 'app.log:LOG-003 expires:2000-01-01 # rotated nightly\n'],
    ['a path:check rule with no reason, which is not a rule', { 'app.log': 0o644 }, 'app.log:LOG-003\n'],
    ['a glob, which is not a rule', { 'app.log': 0o644 }, '*.log\n'],
    ['a check rule for another check', { 'app.log': 0o644 }, '!LOG-002\n'],
  ])('%s sets nothing of LOG-003 aside', async (_label, logs, rules) => {
    const result = await scanOwnTree(tree('api', logs, rules));
    const found = log003(result.findings);
    expect(found).toHaveLength(1);
    expect(found[0].file).toBe('app.log');
    expect(found[0].severity).toBe('medium');
    expect((result.outOfScope ?? []).filter((r) => r.checkId === 'LOG-003')).toEqual([]);
    expect((result.suppressed ?? []).filter((r) => r.checkId === 'LOG-003')).toEqual([]);
  });

  // The same rules inside a tree the tool fetched are that tree's author's,
  // not the person's: `check` does not read them, and the finding stays.
  it.each(['app.log\n', 'app.log:LOG-003 # rotated nightly\n', '!LOG-003\n'])(
    'a fetched tree\'s own .hmaignore (%j) sets nothing aside',
    async (rules) => {
      const fetched = { readHmaIgnore: false } as const;
      const dir = tree('api', { 'app.log': 0o644 }, rules);
      const scanner = new HardeningScanner();
      const result = await scanner.scan({ targetDir: dir, autoFix: false, ...fetched });
      const all = await scanner.reapplyIgnoreFilters(
        result.allFindings ?? [], dir, result.projectType || 'library', undefined, fetched,
      );
      expect(log003(result.findings)).toHaveLength(1);
      expect(log003(result.findings)[0].file).toBe('app.log');
      expect(log003(all)).toHaveLength(1);
      expect(result.outOfScope).toBeUndefined();
      expect(result.suppressed).toBeUndefined();
      expect(scanner.lastOutOfScope).toEqual([]);
      expect(scanner.lastSuppressed).toEqual([]);
    },
  );
});

describe('#426 `secure` on a tree with a 644 app.log', { timeout: 600_000 }, () => {
  // One HOME for the file, so the spawned CLI fetches its model at most once.
  let home = '';
  beforeAll(() => {
    assertDistFresh();
    home = tempDir('hma-log003-file-home-');
  });

  interface SecureJson {
    projectType: string;
    score: number;
    findings: Rec[];
    allFindings: Rec[];
    outOfScope?: Array<Record<string, unknown>>;
    suppressed?: Array<Record<string, unknown>>;
    ignored?: string[];
    hmaignore?: { file: string; rules: Array<Record<string, unknown>>; errors: unknown[] };
  }

  function secure(dir: string, ...args: string[]) {
    const run = spawnSync(process.execPath, [CLI, 'secure', ...args], {
      cwd: dir,
      encoding: 'utf-8',
      env: { ...process.env, HOME: home, NO_COLOR: '1' },
      timeout: 240_000,
    });
    return run.stdout ?? '';
  }

  function secureJson(dir: string, ...args: string[]): SecureJson {
    const out = secure(dir, '--json', ...args);
    return JSON.parse(out.slice(out.indexOf('{'))) as SecureJson;
  }

  it('reports LOG-003 with file app.log, and the score is below 100 and below the same tree at 600', () => {
    const open = secureJson(tree('api', { 'app.log': 0o644 }));
    const closed = secureJson(tree('api', { 'app.log': 0o600 }));
    expect(open.projectType).toBe('api');
    const found = log003(open.findings);
    expect(found).toHaveLength(1);
    expect(found[0].file).toBe('app.log');
    expect(found[0].severity).toBe('medium');
    expect(found[0].passed).toBe(false);
    expect(log003(closed.findings)).toEqual([]);
    expect(open.score).toBeLessThan(100);
    expect(open.score).toBeLessThan(closed.score);
  });

  it('lists it in the text report, under the file it names', () => {
    const out = secure(tree('api', { 'app.log': 0o644 }));
    expect(out).toMatch(/MEDIUM\s+Log File Permissions\n[^\n]*app\.log\n/);
    expect(out).toContain('audit (1 medium)');
  });

  it('with an .hmaignore path rule for the log: off both lists, and --json names the check, the count and the rule', () => {
    const json = secureJson(tree('api', { 'app.log': 0o644 }, 'app.log\n'));
    expect(log003(json.findings)).toEqual([]);
    expect(log003(json.allFindings)).toEqual([]);
    expect(json.outOfScope).toEqual([{ ...LOG003_ROW, suppressedBy: 'hmaignore-path' }]);
    expect(json.hmaignore).toEqual({
      file: '.hmaignore',
      rules: [{
        line: 1,
        rule: 'app.log',
        channel: 'hmaignore-path',
        path: 'app.log',
        matched: 1,
        // Each finding the rule set aside, by check and file.
        excluded: [{ checkId: 'LOG-003', file: 'app.log', severity: 'medium' }],
      }],
      errors: [],
    });
  });

  it('with an .hmaignore path rule for the log: the text report says a finding was excluded by a path rule', () => {
    const out = secure(tree('api', { 'app.log': 0o644 }, 'app.log\n'));
    expect(out).toMatch(/1 finding excluded by \.hmaignore path rules \(1 medium\)/);
    expect(out).toContain('Out of scope, so not scored and not in the exit code.');
  });

  it('with an .hmaignore path:check rule for the log: off both lists, and --json names the check, the count and the rule', () => {
    const json = secureJson(tree('api', { 'app.log': 0o644 }, 'app.log:LOG-003 # rotated nightly\n'));
    expect(log003(json.findings)).toEqual([]);
    expect(log003(json.allFindings)).toEqual([]);
    expect(json.outOfScope).toEqual([{ ...LOG003_ROW, suppressedBy: 'hmaignore-path-check' }]);
    expect(json.hmaignore?.rules).toMatchObject([
      {
        line: 1,
        channel: 'hmaignore-path-check',
        path: 'app.log',
        checkId: 'LOG-003',
        matched: 1,
        excluded: [{ checkId: 'LOG-003', file: 'app.log', severity: 'medium' }],
      },
    ]);
  });

  it('with a path rule for one of two logs: still listed, on the other log', () => {
    const json = secureJson(tree('api', { 'app.log': 0o644, 'error.log': 0o644 }, 'app.log\n'));
    const found = log003(json.findings);
    expect(found).toHaveLength(1);
    expect(found[0].file).toBe('error.log');
    expect(log003(json.allFindings)).toHaveLength(1);
    expect(json.outOfScope).toBeUndefined();
  });

  it('with --ignore LOG-003: off the list, still in the score, and --json names the check, the count and the flag', () => {
    const bare = secureJson(tree('api', { 'app.log': 0o644 }));
    const json = secureJson(tree('api', { 'app.log': 0o644 }), '--ignore', 'LOG-003');
    expect(log003(json.findings)).toEqual([]);
    expect(json.suppressed).toEqual([{ ...LOG003_ROW, suppressedBy: 'ignore-flag' }]);
    expect(json.ignored).toEqual(['LOG-003']);
    expect(json.outOfScope).toBeUndefined();
    expect(json.score).toBe(bare.score);
  });

  it('with an .hmaignore check rule: off the list, still in the score, and --json names the check, the count and the rule', () => {
    const bare = secureJson(tree('api', { 'app.log': 0o644 }));
    const json = secureJson(tree('api', { 'app.log': 0o644 }, '!LOG-003\n'));
    expect(log003(json.findings)).toEqual([]);
    expect(json.suppressed).toEqual([{ ...LOG003_ROW, suppressedBy: 'hmaignore-check' }]);
    expect(json.hmaignore?.rules).toMatchObject([
      { line: 1, rule: '!LOG-003', channel: 'hmaignore-check', matched: 1 },
    ]);
    expect(json.score).toBe(bare.score);
  });
});
