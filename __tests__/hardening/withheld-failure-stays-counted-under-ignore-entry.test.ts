/**
 * #426 — a failed record the scan itself withheld stays counted, whatever
 * ignore entry of the person who runs the scan covers it.
 *
 * The scan withholds a failed record from `findings` on its own in two cases:
 * the record names no file, or its check is outside the detected project type.
 * `coverage` accounts for both: `suppressedFailures` names the second kind by
 * check, `unevidencedFailures` counts the first.
 *
 * An ignore entry sets aside what would have been reported, and the result
 * says so under `suppressed` or `outOfScope` and on the entry's own row. A
 * record the scan had already withheld is counted by `coverage` with the entry
 * as it is without it, the score is the same, and no row says the entry set
 * something aside.
 *
 * `allFindings` is a different list: the re-filter after the semantic merge
 * applies the person's `.hmaignore` to every record of it, as it did before
 * LOG-003 named its log, so a rule of that file that covers the record takes
 * it off that list. The `ignore` and `ignorePaths` settings are applied inside
 * the scan and leave the list alone. What the benchmark then reads is held in
 * `ignore-entry-applies-to-benchmark-records.test.ts`.
 *
 * LOG-003 on a library tree is the case that first showed it: once the failing
 * record named its log, a path rule for that log reached it. Each cell here
 * compares one tree with one entry against the same tree with none.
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

interface Rec {
  checkId: string;
  passed?: boolean;
  fixed?: boolean;
  severity?: string;
  file?: string;
  details?: { files?: string[] };
  suppressed?: boolean;
  suppressedBy?: string;
  notApplicable?: unknown;
}

const LOG003_IDENTITY = {
  checkId: 'LOG-003', name: 'Log File Permissions', category: 'logging', severity: 'medium',
};

/**
 * A library tree: a `package.json` with no dependency that marks another
 * project type. `files` maps a relative path to `[content, mode]`.
 */
function libraryTree(files: Record<string, [string, number]>, hmaignore?: string): string {
  const dir = tempDir('hma-withheld-counted-');
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'x', version: '1.0.0' }));
  for (const [rel, [content, mode]] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
    fs.chmodSync(path.join(dir, rel), mode);
  }
  if (hmaignore !== undefined) fs.writeFileSync(path.join(dir, '.hmaignore'), hmaignore);
  return dir;
}

const ONE_LOG = { 'app.log': ['started\n', 0o644] } as Record<string, [string, number]>;
const TWO_LOGS = {
  'app.log': ['started\n', 0o644],
  'error.log': ['failed\n', 0o644],
} as Record<string, [string, number]>;

/** The scan `secure` runs on the person's own tree, and the lists it prints. */
async function scanOwnTree(dir: string, options: Partial<ScanOptions> = {}) {
  const scanner = new HardeningScanner();
  const result = await scanner.scan({ targetDir: dir, autoFix: false, ...options });
  await refilterAfterSemanticMerge(scanner, result, dir);
  return result;
}

function byCheck(records: readonly Rec[] | undefined, checkId: string): Rec[] {
  return (records ?? []).filter((f) => f.checkId === checkId);
}

function isFailure(f: Rec): boolean {
  return !f.notApplicable && typeof f.passed === 'boolean' && (!f.passed || f.fixed === true);
}

/** What `coverage` says the scan withheld on its own, in a comparable form. */
function withheld(result: Awaited<ReturnType<typeof scanOwnTree>>) {
  return {
    named: [...(result.coverage?.suppressedFailures ?? [])]
      .map((s) => `${s.checkId} ${s.severity}`)
      .sort(),
    unevidenced: result.coverage?.unevidencedFailures,
  };
}

/** Every failed record on `allFindings`, with the file it names and any mark. */
function failedRecords(result: Awaited<ReturnType<typeof scanOwnTree>>): string[] {
  return ((result.allFindings ?? []) as Rec[])
    .filter(isFailure)
    .map((f) => [
      f.checkId, f.severity, f.file ?? '-', (f.details?.files ?? []).join('+') || '-',
      f.suppressed ? `suppressed:${f.suppressedBy}` : 'unmarked',
    ].join(' '))
    .sort();
}

interface Entry {
  /** The person's `.hmaignore`. */
  rules?: string;
  /** What a caller passes for the `ignore` and `ignorePaths` settings. */
  options?: Partial<ScanOptions>;
}

/** The same `.hmaignore`, with each rule moved to a file that is not a log. */
function elsewhere(rules: string | undefined): string | undefined {
  return rules?.replace(/app\.log/g, 'kept-a.txt').replace(/error\.log/g, 'kept-b.txt');
}

/**
 * The entries of the person who runs the scan, one per kind.
 *
 * Each cell compares against the same tree under `elsewhere(rules)`: an
 * `.hmaignore` of the same shape whose path rules name other files. The
 * presence and shape of the file is then the same on both sides (SEC-003
 * reads it), and the only difference is whether a rule covers the logs.
 */
const ENTRIES: Array<[string, Entry]> = [
  ['an .hmaignore path rule for each log', { rules: 'app.log\nerror.log\n' }],
  ['an .hmaignore path:check rule for each log',
    { rules: 'app.log:LOG-003 # rotated nightly\nerror.log:LOG-003 # rotated nightly\n' }],
  ['an .hmaignore path:check family rule for each log',
    { rules: 'app.log:LOG-* # rotated nightly\nerror.log:LOG-* # rotated nightly\n' }],
  ['a path rule for one log and a path:check rule for the other',
    { rules: 'app.log\nerror.log:LOG-003 # rotated nightly\n' }],
  ['the ignorePaths setting for each log', { options: { ignorePaths: ['app.log', 'error.log'] } }],
  ['an .hmaignore check rule', { rules: '!LOG-003\n' }],
  ['an .hmaignore check family rule', { rules: '!LOG-*\n' }],
  ['the ignore setting for the check', { options: { ignore: ['LOG-003'] } }],
  ['the ignore setting in lower case', { options: { ignore: ['log-003'] } }],
];

describe('#426 LOG-003 on a library tree, under each ignore entry of the person', () => {
  it('with no entry the scan withholds it for the project type and coverage names it (guards this block)', async () => {
    const bare = await scanOwnTree(libraryTree(TWO_LOGS));
    expect(bare.projectType).toBe('library');
    expect(byCheck(bare.findings, 'LOG-003')).toEqual([]);
    const all = byCheck(bare.allFindings, 'LOG-003');
    expect(all).toHaveLength(1);
    expect(all[0].passed).toBe(false);
    expect(all[0].severity).toBe('medium');
    expect(all[0].file).toBe('app.log');
    expect(all[0].details?.files).toEqual(['app.log', 'error.log']);
    expect(bare.coverage?.suppressedFailures).toContainEqual(LOG003_IDENTITY);
    expect(bare.outOfScope).toBeUndefined();
    expect(bare.suppressed).toBeUndefined();
  });

  it.each(ENTRIES)('%s: coverage still names it, and no row says the entry set it aside', async (_label, entry) => {
    for (const logs of [ONE_LOG, TWO_LOGS]) {
      const bare = await scanOwnTree(libraryTree(logs));
      const control = await scanOwnTree(libraryTree(logs, elsewhere(entry.rules)));
      const result = await scanOwnTree(libraryTree(logs, entry.rules), entry.options);
      expect(result.projectType).toBe('library');

      // Counted where it was counted with no entry: by check, in coverage.
      expect(result.coverage?.suppressedFailures).toContainEqual(LOG003_IDENTITY);
      expect(withheld(result).named).toEqual(withheld(bare).named);
      expect(withheld(result)).toEqual(withheld(control));

      const all = byCheck(result.allFindings, 'LOG-003');
      if (entry.rules !== undefined) {
        // A rule of the person's `.hmaignore` that covers every log the record
        // names takes the record off `allFindings`, and no other record.
        expect(all).toEqual([]);
        expect(failedRecords(result))
          .toEqual(failedRecords(bare).filter((row) => !row.startsWith('LOG-003 ')));
      } else {
        // A setting of the scan leaves the list alone: the record is where it
        // was, names what it named, and carries no mark.
        expect(all).toHaveLength(1);
        expect(all[0].passed).toBe(false);
        expect(all[0].severity).toBe('medium');
        expect(all[0].file).toBe('app.log');
        expect(all[0].details?.files).toEqual(Object.keys(logs));
        expect(all[0].suppressed).toBeUndefined();
        expect(all[0].suppressedBy).toBeUndefined();
        expect(failedRecords(result)).toEqual(failedRecords(bare));
      }

      // The entry took nothing out of `findings`, so no row says it did.
      expect(byCheck(result.findings, 'LOG-003')).toEqual([]);
      expect(result.outOfScope).toBeUndefined();
      expect(result.suppressed).toBeUndefined();
      for (const row of result.hmaignore?.rules ?? []) {
        expect(row.matched, `matched of the rule on line ${row.line}`).toBe(0);
      }
      expect(result.score).toBe(bare.score);
      expect(result.findings.map((f) => f.checkId).sort())
        .toEqual(bare.findings.map((f) => f.checkId).sort());
    }
  });

  it('scan() alone, before the re-filter, gives the same account under each entry', async () => {
    const bare = await new HardeningScanner().scan({ targetDir: libraryTree(TWO_LOGS), autoFix: false });
    for (const [label, entry] of ENTRIES) {
      const result = await new HardeningScanner().scan({
        targetDir: libraryTree(TWO_LOGS, entry.rules), autoFix: false, ...entry.options,
      });
      const control = await new HardeningScanner().scan({
        targetDir: libraryTree(TWO_LOGS, elsewhere(entry.rules)), autoFix: false,
      });
      expect(result.coverage?.suppressedFailures, label).toContainEqual(LOG003_IDENTITY);
      expect(withheld(result).named, label).toEqual(withheld(bare).named);
      expect(withheld(result), label).toEqual(withheld(control));
      expect(byCheck(result.allFindings, 'LOG-003'), label).toHaveLength(1);
      expect(result.outOfScope, label).toBeUndefined();
      expect(result.suppressed, label).toBeUndefined();
    }
  });

  it('a directory rule over a log directory the check does not read changes nothing', async () => {
    const bare = await scanOwnTree(libraryTree(ONE_LOG));
    const result = await scanOwnTree(libraryTree(ONE_LOG, 'logs/\n'));
    expect(withheld(result)).toEqual(withheld(bare));
    expect(failedRecords(result)).toEqual(failedRecords(bare));
  });
});

describe('#426 the same account for every other failed record the scan withheld', () => {
  // NET-001 matches inside `mcp.json` and is outside the library project type:
  // a failed record that names a file, withheld by the scan (the fixture of
  // `log-finding-loss.test.ts`).
  const HIDDEN = {
    'index.js': ['module.exports = {};\n', 0o644],
    'mcp.json': [JSON.stringify({ servers: { s: { args: ['server.js', '--host', '0.0.0.0'] } } }), 0o644],
  } as Record<string, [string, number]>;

  it('the tree has a failed record with a file that the scan withholds (guards the next cell)', async () => {
    const bare = await scanOwnTree(libraryTree(HIDDEN));
    expect(bare.projectType).toBe('library');
    expect((bare.coverage?.suppressedFailures ?? []).map((s) => s.checkId)).toContain('NET-001');
    expect(byCheck(bare.findings, 'NET-001')).toEqual([]);
    expect(byCheck(bare.allFindings, 'NET-001')[0]?.file).toBe('mcp.json');
  });

  it.each([
    ['an .hmaignore path rule for its file', { rules: 'mcp.json\n' }],
    ['an .hmaignore path:check rule for its file', { rules: 'mcp.json:NET-001 # local only\n' }],
    ['the ignorePaths setting for its file', { options: { ignorePaths: ['mcp.json'] } }],
    ['an .hmaignore check rule', { rules: '!NET-001\n' }],
    ['the ignore setting for the check', { options: { ignore: ['NET-001'] } }],
  ] as Array<[string, Entry]>)(
    'NET-001 outside its project type, under %s, is still named by coverage',
    async (_label, entry) => {
      const bare = await scanOwnTree(libraryTree(HIDDEN));
      const result = await scanOwnTree(libraryTree(HIDDEN, entry.rules), entry.options);
      expect((result.coverage?.suppressedFailures ?? []).filter((s) => s.checkId === 'NET-001'))
        .toEqual((bare.coverage?.suppressedFailures ?? []).filter((s) => s.checkId === 'NET-001'));
      // An `.hmaignore` rule takes the record off `allFindings`; a setting of
      // the scan leaves it there, unmarked.
      expect(byCheck(result.allFindings, 'NET-001').filter(isFailure).map((f) => f.file))
        .toEqual(entry.rules !== undefined
          ? []
          : byCheck(bare.allFindings, 'NET-001').filter(isFailure).map((f) => f.file));
      for (const f of byCheck(result.allFindings, 'NET-001')) expect(f.suppressed).toBeUndefined();
      expect((result.outOfScope ?? []).filter((r) => r.checkId === 'NET-001')).toEqual([]);
      expect((result.suppressed ?? []).filter((r) => r.checkId === 'NET-001')).toEqual([]);
    },
  );

  // A bare mcp tree: SEC-001 fails there and names no file (the fixture of
  // `ignore-suppression-scope.test.ts`), so the scan counts it and lists it
  // nowhere.
  function mcpTree(hmaignore?: string): string {
    const dir = tempDir('hma-withheld-counted-mcp-');
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({
      name: 'x', version: '1.0.0', dependencies: { '@modelcontextprotocol/sdk': '^1.0.0' },
    }));
    if (hmaignore !== undefined) fs.writeFileSync(path.join(dir, '.hmaignore'), hmaignore);
    return dir;
  }
  const pathlessFailures = (records: readonly Rec[] | undefined) =>
    byCheck(records, 'SEC-001').filter((f) => isFailure(f) && !f.file);

  it('the tree has a failed record that names no file (guards the next cell)', async () => {
    const bare = await scanOwnTree(mcpTree());
    expect(bare.projectType).toBe('mcp');
    expect(pathlessFailures(bare.allFindings)).toHaveLength(1);
    expect(byCheck(bare.findings, 'SEC-001')).toEqual([]);
    expect(bare.coverage?.unevidencedFailures).toBeGreaterThan(0);
  });

  it.each([
    ['an .hmaignore check rule', { rules: '!SEC-001\n' }],
    ['an .hmaignore check family rule', { rules: '!SEC-*\n' }],
    ['the ignore setting for the check', { options: { ignore: ['SEC-001'] } }],
  ] as Array<[string, Entry]>)(
    'SEC-001 with no file, under %s, stays in the count',
    async (_label, entry) => {
      const bare = await scanOwnTree(mcpTree());
      const result = await scanOwnTree(mcpTree(entry.rules), entry.options);
      expect(result.coverage?.unevidencedFailures).toBe(bare.coverage?.unevidencedFailures);
      expect(withheld(result)).toEqual(withheld(bare));
      // An `.hmaignore` rule takes the record off `allFindings`; a setting of
      // the scan leaves it there, unmarked.
      if (entry.rules !== undefined) {
        expect(pathlessFailures(result.allFindings)).toEqual([]);
      } else {
        expect(pathlessFailures(result.allFindings)).toHaveLength(1);
        expect(pathlessFailures(result.allFindings)[0].suppressed).toBeUndefined();
      }
      expect((result.suppressed ?? []).filter((r) => r.checkId === 'SEC-001')).toEqual([]);
      expect((result.outOfScope ?? []).filter((r) => r.checkId === 'SEC-001')).toEqual([]);
      expect(result.score).toBe(bare.score);
    },
  );
});

describe('#426 an entry still sets aside what would have been reported', () => {
  // The other half: on a tree where LOG-003 is reported, the entry sets it
  // aside and the result says so. Held in full in `log003-records-file.test.ts`;
  // one cell here so both halves read side by side.
  it('on an api tree a path rule for the log puts LOG-003 out of scope, and coverage does not name it twice', async () => {
    const dir = tempDir('hma-withheld-counted-api-');
    fs.writeFileSync(path.join(dir, 'package.json'),
      JSON.stringify({ name: 'x', version: '1.0.0', dependencies: { express: '^4.18.0' } }));
    fs.writeFileSync(path.join(dir, 'app.log'), 'started\n');
    fs.chmodSync(path.join(dir, 'app.log'), 0o644);
    fs.writeFileSync(path.join(dir, '.hmaignore'), 'app.log\n');
    const result = await scanOwnTree(dir);
    expect(result.projectType).toBe('api');
    expect(result.outOfScope).toEqual([{ ...LOG003_IDENTITY, count: 1, suppressedBy: 'hmaignore-path' }]);
    expect((result.coverage?.suppressedFailures ?? []).filter((s) => s.checkId === 'LOG-003')).toEqual([]);
    expect(byCheck(result.allFindings, 'LOG-003')).toEqual([]);
  });
});

describe('#426 `secure --json` on a library tree with a 644 app.log', { timeout: 600_000 }, () => {
  let home = '';
  beforeAll(() => {
    assertDistFresh();
    home = tempDir('hma-withheld-counted-home-');
  });

  interface SecureJson {
    projectType: string;
    score: number;
    findings: Rec[];
    allFindings: Rec[];
    outOfScope?: unknown[];
    suppressed?: unknown[];
    ignored?: string[];
    hmaignore?: { rules: Array<{ line: number; matched: number }> };
    coverage?: { suppressedFailures?: Array<Record<string, unknown>>; unevidencedFailures?: number };
  }

  function secureJson(dir: string, ...args: string[]): SecureJson {
    const run = spawnSync(process.execPath, [CLI, 'secure', '--json', ...args], {
      cwd: dir,
      encoding: 'utf-8',
      env: { ...process.env, HOME: home, NO_COLOR: '1' },
      timeout: 240_000,
    });
    const out = run.stdout ?? '';
    return JSON.parse(out.slice(out.indexOf('{'))) as SecureJson;
  }

  it.each([
    ['an .hmaignore path rule for the log', 'app.log\n'],
    ['an .hmaignore path:check rule for the log', 'app.log:LOG-003 # rotated nightly\n'],
    ['an .hmaignore check rule', '!LOG-003\n'],
  ])('with %s: coverage names LOG-003 as with no entry, and the rule takes the record off allFindings', (_label, rules) => {
    const bare = secureJson(libraryTree(ONE_LOG));
    const control = secureJson(libraryTree(ONE_LOG, elsewhere(rules)));
    const json = secureJson(libraryTree(ONE_LOG, rules));
    expect(json.projectType).toBe('library');
    expect(bare.coverage?.suppressedFailures).toContainEqual(LOG003_IDENTITY);
    expect(json.coverage?.suppressedFailures).toEqual(bare.coverage?.suppressedFailures);
    expect(json.coverage?.unevidencedFailures).toBe(control.coverage?.unevidencedFailures);
    const before = byCheck(bare.allFindings, 'LOG-003');
    expect(before).toHaveLength(1);
    expect(before[0].passed).toBe(false);
    expect(before[0].severity).toBe('medium');
    expect(before[0].file).toBe('app.log');
    expect(byCheck(json.allFindings, 'LOG-003')).toEqual([]);
    expect(json.outOfScope).toBeUndefined();
    expect(json.suppressed).toBeUndefined();
    for (const row of json.hmaignore?.rules ?? []) expect(row.matched).toBe(0);
    expect(json.score).toBe(bare.score);
  });

  // `--ignore` takes every record of the named check off both lists of
  // `--json`, as it did before the record named a file, and `ignored` carries
  // the flag as given. The count is what this holds: coverage names the check.
  it('with --ignore LOG-003: coverage names LOG-003, and ignored names the flag', () => {
    const bare = secureJson(libraryTree(ONE_LOG));
    const json = secureJson(libraryTree(ONE_LOG), '--ignore', 'LOG-003');
    expect(json.projectType).toBe('library');
    expect(json.coverage?.suppressedFailures).toContainEqual(LOG003_IDENTITY);
    expect(json.coverage?.suppressedFailures).toEqual(bare.coverage?.suppressedFailures);
    expect(json.coverage?.unevidencedFailures).toBe(bare.coverage?.unevidencedFailures);
    expect(json.ignored).toEqual(['LOG-003']);
    expect(json.outOfScope).toBeUndefined();
    expect(json.suppressed).toBeUndefined();
    expect(json.score).toBe(bare.score);
  });
});
