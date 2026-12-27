/**
 * #426 — an ignore entry of the person who runs the scan applies to every
 * record of `allFindings` it covers, as it did before LOG-003 named its log.
 *
 * `allFindings` is the list `secure -b oasb-1` and `-b oasb-2` hand to the
 * benchmark, which maps records to controls by check ID. The re-filter after
 * the semantic merge applies the person's `.hmaignore` to that list. These
 * cells hold that for the two kinds of failed record that are outside
 * `findings`: one that names no file, and one whose check is outside the
 * project type. Each cell compares one tree with one entry against the same
 * tree with none.
 *
 * `coverage`, which is built inside the scan, counts those records the same
 * with and without the entry; the last cell of each block holds that beside
 * the list.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import { HardeningScanner } from '../../src/hardening/scanner';
import { refilterAfterSemanticMerge } from '../../src/hardening/semantic-refilter';
import { generateBenchmarkReport } from '../../src/benchmarks/benchmark-report';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const CLI = path.resolve(__dirname, '../../dist/cli.js');

interface Rec {
  checkId: string;
  passed?: boolean;
  fixed?: boolean;
  severity?: string;
  file?: string;
  notApplicable?: unknown;
}

type Files = Record<string, [string, number]>;

function tree(pkg: object, files: Files, hmaignore?: string): string {
  const dir = tempDir('hma-entry-benchmark-');
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify(pkg));
  for (const [rel, [content, mode]] of Object.entries(files)) {
    fs.writeFileSync(path.join(dir, rel), content);
    fs.chmodSync(path.join(dir, rel), mode);
  }
  if (hmaignore !== undefined) fs.writeFileSync(path.join(dir, '.hmaignore'), hmaignore);
  return dir;
}

/** The scan `secure` runs on the person's own tree, and the lists it then holds. */
async function scanOwnTree(dir: string) {
  const scanner = new HardeningScanner();
  const result = await scanner.scan({ targetDir: dir, autoFix: false });
  await refilterAfterSemanticMerge(scanner, result, dir);
  return result;
}
type Scan = Awaited<ReturnType<typeof scanOwnTree>>;

function failed(result: Scan, checkId: string): Rec[] {
  return ((result.allFindings ?? []) as Rec[])
    .filter((f) => f.checkId === checkId && !f.notApplicable && f.passed === false);
}

/** The status of one control, from the report `secure -b oasb-1` builds. */
function control(result: Scan, id: string): string {
  const report = generateBenchmarkReport(
    result.allFindings ?? [], 'L1', undefined,
    { rows: [...(result.suppressed ?? []), ...(result.outOfScope ?? [])], ignored: [] },
  );
  const found = report.categories.flatMap((c) => c.controls).find((c) => c.controlId === id);
  if (!found) throw new Error(`control ${id} is not in the report`);
  return found.status;
}

function named(result: Scan): string[] {
  return (result.coverage?.suppressedFailures ?? []).map((s) => s.checkId).sort();
}

const API = { name: 'x', version: '1.0.0', dependencies: { express: '^4.18.0' } };
const LIBRARY = { name: 'x', version: '1.0.0' };

// An api tree where two checks that apply to it fail without naming a file:
// NET-004 (a debug route in the source) and PERM-002 (an executable
// `config.json`). PERM-002 is the only failing check of control 2.2.
const PATHLESS: Files = {
  'server.js': ["const app = require('express')();\napp.get('/admin', (q, s) => s.end('ok'));\n", 0o644],
  'config.json': ['{}\n', 0o755],
};

describe('#426 a check rule applies to a failed record that names no file', () => {
  it('with no entry both records are on allFindings and control 2.2 fails (guards this block)', async () => {
    const bare = await scanOwnTree(tree(API, PATHLESS));
    expect(bare.projectType).toBe('api');
    for (const id of ['NET-004', 'PERM-002']) {
      expect(failed(bare, id), id).toHaveLength(1);
      expect(failed(bare, id)[0].file, id).toBeUndefined();
      expect(bare.findings.filter((f) => f.checkId === id), id).toEqual([]);
    }
    expect(control(bare, '2.2')).toBe('failed');
    expect(control(bare, '4.3')).toBe('failed');
  });

  // Control 2.2 also maps PERM-001, which passes on this tree. The check rule
  // leaves that record, so the control passes on it; the family rule covers it
  // too, so no record of the control is left and it is unverified.
  it.each([
    ['a check rule', '!PERM-002\n', 'passed'],
    ['a check family rule', '!PERM-*\n', 'unverified'],
  ])('PERM-002 under %s leaves the list the benchmark reads, and control 2.2 is not failed by it', async (_label, rules, status) => {
    const bare = await scanOwnTree(tree(API, PATHLESS));
    const result = await scanOwnTree(tree(API, PATHLESS, rules));
    expect(failed(result, 'PERM-002')).toEqual([]);
    expect(control(result, '2.2')).toBe(status);
    // The other record is where it was.
    expect(failed(result, 'NET-004')).toHaveLength(1);
    expect(control(result, '4.3')).toBe('failed');
    // The result carries the rule, and the score is the one with no entry.
    expect(result.hmaignore?.rules.map((r) => r.rule)).toEqual([rules.trim()]);
    expect(result.score).toBe(bare.score);
  });

  it.each([
    ['a check rule', '!NET-004\n'],
    ['a check family rule', '!NET-*\n'],
  ])('NET-004 under %s leaves the list the benchmark reads', async (_label, rules) => {
    const bare = await scanOwnTree(tree(API, PATHLESS));
    const result = await scanOwnTree(tree(API, PATHLESS, rules));
    expect(failed(result, 'NET-004')).toEqual([]);
    expect(failed(result, 'PERM-002')).toHaveLength(1);
    expect(control(result, '2.2')).toBe('failed');
    expect(result.hmaignore?.rules.map((r) => r.rule)).toEqual([rules.trim()]);
    expect(result.score).toBe(bare.score);
  });

  it('coverage counts both records the same under each rule', async () => {
    const bare = await scanOwnTree(tree(API, PATHLESS));
    for (const rules of ['!PERM-002\n', '!NET-004\n', '!PERM-002\n!NET-004\n']) {
      const result = await scanOwnTree(tree(API, PATHLESS, rules));
      expect(result.coverage?.unevidencedFailures, rules).toBe(bare.coverage?.unevidencedFailures);
      expect(named(result), rules).toEqual(named(bare));
    }
  });
});

// A library tree whose `mcp.json` fails checks outside the library project
// type, each naming the file: TOOL-001 (controls 2.3 and 4.1) and MCP-006
// (control 5.2) among them. `app.log` adds LOG-003, which no control maps.
const OUTSIDE_TYPE: Files = {
  'index.js': ['module.exports = {};\n', 0o644],
  'mcp.json': [JSON.stringify({ servers: { s: { args: ['server.js', '--host', '0.0.0.0'] } } }), 0o644],
  'app.log': ['started\n', 0o644],
};
const MCP_JSON_CHECKS = ['TOOL-001', 'MCP-006', 'NET-001'];

describe('#426 a path rule applies to a failed record whose check is outside the project type', () => {
  it('with no entry the records are on allFindings with their file and the controls fail (guards this block)', async () => {
    const bare = await scanOwnTree(tree(LIBRARY, OUTSIDE_TYPE));
    expect(bare.projectType).toBe('library');
    for (const id of MCP_JSON_CHECKS) {
      expect(failed(bare, id).map((f) => f.file), id).toEqual(['mcp.json']);
      expect(bare.findings.filter((f) => f.checkId === id), id).toEqual([]);
      expect(named(bare), id).toContain(id);
    }
    expect(failed(bare, 'LOG-003').map((f) => f.file)).toEqual(['app.log']);
    expect(named(bare)).toContain('LOG-003');
    for (const id of ['2.3', '4.1', '5.2']) expect(control(bare, id), id).toBe('failed');
  });

  it('a path rule for mcp.json takes its records off the list the benchmark reads, and the controls are unverified', async () => {
    const bare = await scanOwnTree(tree(LIBRARY, OUTSIDE_TYPE));
    const result = await scanOwnTree(tree(LIBRARY, OUTSIDE_TYPE, 'mcp.json\n'));
    for (const id of MCP_JSON_CHECKS) expect(failed(result, id), id).toEqual([]);
    expect(((result.allFindings ?? []) as Rec[]).filter((f) => f.passed === false && f.file === 'mcp.json')).toEqual([]);
    for (const id of ['2.3', '4.1', '5.2']) expect(control(result, id), id).toBe('unverified');
    // The log is not under the rule: its record is where it was.
    expect(failed(result, 'LOG-003').map((f) => f.file)).toEqual(['app.log']);
    expect(result.hmaignore?.rules.map((r) => r.rule)).toEqual(['mcp.json']);
    expect(result.score).toBe(bare.score);
  });

  it('a path:check rule takes that one record off the list, and the others on the file stay', async () => {
    const marker = ['mcp.json', 'TOOL-001'].join(':');
    const result = await scanOwnTree(tree(LIBRARY, OUTSIDE_TYPE, `${marker} # local only\n`));
    expect(failed(result, 'TOOL-001')).toEqual([]);
    expect(failed(result, 'MCP-006').map((f) => f.file)).toEqual(['mcp.json']);
    expect(control(result, '4.1')).toBe('unverified');
    expect(control(result, '5.2')).toBe('failed');
  });

  it('a path rule for app.log takes the LOG-003 record off the list, and the records of mcp.json stay', async () => {
    const result = await scanOwnTree(tree(LIBRARY, OUTSIDE_TYPE, 'app.log\n'));
    expect(failed(result, 'LOG-003')).toEqual([]);
    for (const id of MCP_JSON_CHECKS) expect(failed(result, id).map((f) => f.file), id).toEqual(['mcp.json']);
    for (const id of ['2.3', '4.1', '5.2']) expect(control(result, id), id).toBe('failed');
  });

  it('coverage names every one of those checks under each rule, as with no entry', async () => {
    const bare = await scanOwnTree(tree(LIBRARY, OUTSIDE_TYPE));
    for (const rules of ['mcp.json\n', 'app.log\n', 'mcp.json\napp.log\n', '!TOOL-001\n']) {
      const result = await scanOwnTree(tree(LIBRARY, OUTSIDE_TYPE, rules));
      expect(named(result), rules).toEqual(named(bare));
      expect(result.coverage?.unevidencedFailures, rules).toBe(bare.coverage?.unevidencedFailures);
    }
  });
});

describe('#426 `secure -b oasb-1 --json` reads the list the entry was applied to', { timeout: 600_000 }, () => {
  let home = '';
  beforeAll(() => {
    assertDistFresh();
    home = tempDir('hma-entry-benchmark-home-');
  });

  interface BenchmarkJson {
    categories: Array<{ controls: Array<{ controlId: string; status: string }> }>;
  }

  function statuses(dir: string, ids: string[]): Record<string, string> {
    const run = spawnSync(process.execPath, [CLI, 'secure', '-b', 'oasb-1', '--json'], {
      cwd: dir,
      encoding: 'utf-8',
      env: { ...process.env, HOME: home, NO_COLOR: '1' },
      timeout: 240_000,
    });
    const out = run.stdout ?? '';
    const json = JSON.parse(out.slice(out.indexOf('{'))) as BenchmarkJson;
    const controls = json.categories.flatMap((c) => c.controls);
    return Object.fromEntries(ids.map((id) => [id, controls.find((c) => c.controlId === id)?.status ?? 'absent']));
  }

  it('a check rule for PERM-002: control 2.2 fails with no entry and passes under the rule', () => {
    expect(statuses(tree(API, PATHLESS), ['2.2'])).toEqual({ '2.2': 'failed' });
    expect(statuses(tree(API, PATHLESS, '!PERM-002\n'), ['2.2'])).toEqual({ '2.2': 'passed' });
  });

  it('a path rule for mcp.json on a library: its controls fail with no entry and are unverified under the rule', () => {
    const ids = ['2.3', '4.1', '5.2'];
    expect(statuses(tree(LIBRARY, OUTSIDE_TYPE), ids)).toEqual({ '2.3': 'failed', '4.1': 'failed', '5.2': 'failed' });
    expect(statuses(tree(LIBRARY, OUTSIDE_TYPE, 'mcp.json\n'), ids))
      .toEqual({ '2.3': 'unverified', '4.1': 'unverified', '5.2': 'unverified' });
  });
});
