/**
 * OASB-1 control 5.1 fails on a tree whose only failing record among the
 * control's mapped checks is CRED-001: a GitHub token in
 * `.claude/settings.json`. The same holds under `--dry-run`, which previews
 * fixes and leaves the file as it was.
 *
 * The fixture token is assembled at test time (prefix + repeated filler) so
 * no key-shaped literal sits in a tracked file.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFreshIfPresent, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { OASB_1_CATEGORIES } from '../../src/benchmarks/oasb-1';

beforeAll(assertDistFreshIfPresent);

const FLAGS = ['--ci', '-b', 'oasb-1', '--no-machine-posture'];
const MAPPED = OASB_1_CATEGORIES.flatMap((c) => c.controls).find((c) => c.id === '5.1')!.checkIds;

let tree: string;
let home: string;
let settingsPath: string;
let settingsBody: string;

beforeAll(() => {
  tree = tempDir('hma-5-1-token-');
  home = tempDir('hma-home-');
  fs.mkdirSync(path.join(tree, '.claude'));
  settingsPath = path.join(tree, '.claude', 'settings.json');
  const token = 'ghp_' + 'A'.repeat(36);
  settingsBody = JSON.stringify({ env: { GITHUB_TOKEN: token } }) + '\n';
  fs.writeFileSync(settingsPath, settingsBody);
});

afterAll(() => {
  for (const d of [tree, home]) {
    try { fs.rmSync(d, { recursive: true, force: true }); } catch { /* best effort */ }
  }
});

function run(args: string[]) {
  const r = spawnSync(process.execPath, [CLI, 'secure', tree, ...args], {
    encoding: 'utf8',
    timeout: 240_000,
    maxBuffer: 64 * 1024 * 1024,
    env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: home },
  });
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

function json(stdout: string): any {
  return JSON.parse(stdout.slice(stdout.indexOf('{')));
}

function control51(stdout: string): any {
  return json(stdout).categories.flatMap((x: any) => x.controls).find((x: any) => x.controlId === '5.1');
}

describe('control 5.1 fails on a GitHub token recorded only as CRED-001', { timeout: 300_000 }, () => {
  it('fixture guard: among the checks 5.1 maps, CRED-001 is the only failing record', () => {
    const body = json(run(['--ci', '--no-machine-posture', '--json']).stdout);
    const failing = (body.allFindings ?? body.findings).filter(
      (f: any) => f.passed === false && MAPPED.includes(f.checkId),
    );
    expect(failing.map((f: any) => f.checkId)).toEqual(['CRED-001']);
    expect(failing[0].file).toBe('.claude/settings.json');
    expect(failing[0].line).toBe(1);
    expect(failing[0].severity).toBe('critical');
  });

  it('json: 5.1 is failed and cites the CRED-001 record with file:line', () => {
    const c = control51(run([...FLAGS, '--json']).stdout);
    expect(c.status).toBe('failed');
    expect(c.failingRecords).toEqual([{ checkId: 'CRED-001', file: '.claude/settings.json', line: 1 }]);
    expect(c.findings).toHaveLength(1);
    expect(c.findings[0]).toMatch(/^CRED-001: .*\(\.claude\/settings\.json:1\)$/);
  });

  it('text: [-] 5.1 with the CRED-001 evidence line, exit 1', () => {
    const r = run([...FLAGS, '--verbose']);
    expect(r.stdout).toMatch(/\[-\] 5\.1: No Hardcoded Credentials/);
    expect(r.stdout).not.toMatch(/\[\+\] 5\.1: No Hardcoded Credentials/);
    expect(r.stdout).toMatch(/CRED-001: .*\.claude\/settings\.json:1/);
    expect(r.status).toBe(1);
  });

  it('--dry-run: 5.1 is still failed on the CRED-001 record and the file is unchanged', () => {
    const c = control51(run([...FLAGS, '--json', '--dry-run']).stdout);
    expect(c.status).toBe('failed');
    expect(c.failingRecords).toEqual([{ checkId: 'CRED-001', file: '.claude/settings.json', line: 1 }]);
    expect(fs.readFileSync(settingsPath, 'utf8')).toBe(settingsBody);
  });
});
