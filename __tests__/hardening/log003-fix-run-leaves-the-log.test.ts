/**
 * #426 — LOG-003 is listed once it names its log, so what a `--fix` run says
 * about it is read by the person. No fix changes a log's mode: the finding
 * says so (`fixable: false`), a dry run does not mark it as one the run would
 * fix, and a `--fix` run leaves the log's mode and the finding as they were.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import { HardeningScanner } from '../../src/hardening/scanner';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const CLI = path.resolve(__dirname, '../../dist/cli.js');

const LOGS = ['app.log', 'error.log', 'debug.log', 'access.log'];

interface Rec {
  checkId: string;
  passed?: boolean;
  fixable?: boolean;
  fixed?: boolean;
  wouldFix?: boolean;
  file?: string;
}

/** An api tree: a `package.json` that depends on express, and the logs. */
function apiTree(logs: string[], mode = 0o644): string {
  const dir = tempDir('hma-log003-fix-');
  fs.writeFileSync(path.join(dir, 'package.json'),
    JSON.stringify({ name: 'x', version: '1.0.0', dependencies: { express: '^4.18.0' } }));
  for (const log of logs) {
    fs.writeFileSync(path.join(dir, log), 'started\n');
    fs.chmodSync(path.join(dir, log), mode);
  }
  return dir;
}

const log003 = (records: readonly Rec[] | undefined) => (records ?? []).filter((f) => f.checkId === 'LOG-003');
const modeOf = (dir: string, log: string) => fs.statSync(path.join(dir, log)).mode & 0o777;

describe('#426 LOG-003 under --fix', () => {
  it.each(LOGS)('a dry run lists the finding on %s and does not mark it as one the run would fix', async (log) => {
    const dir = apiTree([log]);
    const result = await new HardeningScanner().scan({ targetDir: dir, autoFix: true, dryRun: true });
    const listed = log003(result.findings as Rec[]);
    expect(listed).toHaveLength(1);
    expect(listed[0].file).toBe(log);
    expect(listed[0].passed).toBe(false);
    expect(listed[0].fixable).toBe(false);
    expect(listed[0].wouldFix).toBeUndefined();
    expect(modeOf(dir, log)).toBe(0o644);
  });

  it.each([
    ['644', 0o644], ['664', 0o664], ['666', 0o666], ['604', 0o604],
  ] as Array<[string, number]>)('a --fix run leaves a log of mode %s and the finding as they were', async (_label, mode) => {
    const dir = apiTree(LOGS, mode);
    const plain = await new HardeningScanner().scan({ targetDir: apiTree(LOGS, mode), autoFix: false });
    const result = await new HardeningScanner().scan({ targetDir: dir, autoFix: true });
    for (const log of LOGS) expect(modeOf(dir, log), log).toBe(mode);
    const listed = log003(result.findings as Rec[]);
    expect(listed).toHaveLength(1);
    expect(listed[0].passed).toBe(false);
    expect(listed[0].fixed).toBe(false);
    expect(listed[0].fixable).toBe(false);
    expect(listed[0].file).toBe('app.log');
    // The same record a run with no --fix lists.
    expect(log003(plain.findings as Rec[])[0]).toMatchObject({ passed: false, fixed: false, fixable: false, file: 'app.log' });
  });

  it('every finding a dry run marks as one it would fix is fixed by the --fix run on the same tree', async () => {
    const dry = await new HardeningScanner().scan({ targetDir: apiTree(['app.log']), autoFix: true, dryRun: true });
    const wet = await new HardeningScanner().scan({ targetDir: apiTree(['app.log']), autoFix: true });
    const marked = (dry.findings as Rec[]).filter((f) => f.wouldFix).map((f) => f.checkId).sort();
    const fixed = ((wet.allFindings ?? []) as Rec[]).filter((f) => f.fixed).map((f) => f.checkId).sort();
    expect(marked).not.toContain('LOG-003');
    for (const id of marked) expect(fixed, id).toContain(id);
  });
});

describe('#426 `secure --fix --dry-run` on an api tree with a 644 app.log', { timeout: 600_000 }, () => {
  let home = '';
  beforeAll(() => {
    assertDistFresh();
    home = tempDir('hma-log003-fix-home-');
  });

  function secure(dir: string, ...args: string[]) {
    return spawnSync(process.execPath, [CLI, 'secure', ...args], {
      cwd: dir,
      encoding: 'utf-8',
      env: { ...process.env, HOME: home, NO_COLOR: '1' },
      timeout: 240_000,
    });
  }

  it('--json: LOG-003 is listed under app.log, not fixable and not marked', () => {
    const dir = apiTree(['app.log']);
    const out = secure(dir, '--fix', '--dry-run', '--json').stdout ?? '';
    const json = JSON.parse(out.slice(out.indexOf('{'))) as { findings: Rec[] };
    const listed = log003(json.findings);
    expect(listed).toHaveLength(1);
    expect(listed[0].file).toBe('app.log');
    expect(listed[0].fixable).toBe(false);
    expect(listed[0].wouldFix).toBeUndefined();
    expect(modeOf(dir, 'app.log')).toBe(0o644);
  });

  it('text: the count of issues the run would fix is the count --json marks, and LOG-003 is not among them', () => {
    const dir = apiTree(['app.log']);
    const out = secure(dir, '--fix', '--dry-run', '--json').stdout ?? '';
    const json = JSON.parse(out.slice(out.indexOf('{'))) as { findings: Rec[] };
    const marked = json.findings.filter((f) => f.wouldFix);
    expect(marked.map((f) => f.checkId)).not.toContain('LOG-003');

    const text = secure(dir, '--fix', '--dry-run').stdout ?? '';
    expect(text).toContain('Log File Permissions');
    expect(text).toContain('No changes were made.');
    const said = /Dry run complete: (\d+) issues? auto-fixable/.exec(text);
    expect(said ? Number(said[1]) : 0).toBe(marked.length);
  });
});
