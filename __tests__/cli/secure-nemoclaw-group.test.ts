/**
 * `secure` runs the NemoClaw check group (HMA-NMC) when the target holds a
 * `.nemoclaw/` directory or the home directory holds `~/.nemoclaw`.
 *
 * Before this, NemoClawScanner was constructed by no command: a NemoClaw
 * install was listed under Machine Posture as "Not scanned here" and no
 * HMA-NMC check ran anywhere. The group reads this machine (Docker, listening
 * ports, processes, shell history) as well as the NemoClaw directory, so it is
 * advisory: reported on `nemoClaw` and in its own text section, and never in
 * the target's findings, score or exit code.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFresh);

const ROOT = path.resolve(__dirname, '../..');
const CLI = path.join(ROOT, 'dist', 'cli.js');

function target(withNemoClaw: boolean): string {
  const dir = tempDir('hma-nmc-target-');
  writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 't', version: '1.0.0' }));
  if (withNemoClaw) mkdirSync(path.join(dir, '.nemoclaw'));
  return dir;
}

function home(withNemoClaw: boolean): string {
  const dir = tempDir('hma-nmc-home-');
  if (withNemoClaw) mkdirSync(path.join(dir, '.nemoclaw'));
  return dir;
}

function run(dir: string, homeDir: string, args: string[]) {
  return spawnSync('node', [CLI, 'secure', dir, '--ci', '--static-only', ...args], {
    encoding: 'utf8',
    timeout: 120_000,
    maxBuffer: 64 * 1024 * 1024,
    // The group runs behind the machine-posture gate, which this variable
    // closes; the suite sets it for every spawn.
    env: { ...process.env, HOME: homeDir, OPENA2A_CORPUS_DETERMINISTIC: '' },
  });
}

interface Doc {
  score: number;
  exitCode: number;
  projectType: string;
  findings: Array<{ checkId: string }>;
  nemoClaw?: { dir: string; source: string; findings: Array<{ checkId: string }> };
}

function scan(dir: string, homeDir: string, extra: string[] = []): Doc {
  return JSON.parse((run(dir, homeDir, ['--json', ...extra]).stdout || '').trim());
}

const nmcIds = (doc: Doc): string[] => (doc.nemoClaw?.findings ?? []).map((f) => f.checkId).filter((id) => id.startsWith('HMA-NMC-'));

describe('secure runs the NemoClaw check group', () => {
  it("runs on the target's own .nemoclaw/", () => {
    const doc = scan(target(true), home(false));
    expect(doc.nemoClaw?.source).toBe('target');
    expect(nmcIds(doc)).toContain('HMA-NMC-001');
    expect(nmcIds(doc)).toContain('HMA-NMC-040');
    expect(nmcIds(doc)).not.toContain('HMA-NMC-000');
  }, 120_000);

  it('runs on a ~/.nemoclaw install', () => {
    const doc = scan(target(false), home(true));
    expect(doc.nemoClaw?.source).toBe('home');
    expect(doc.nemoClaw?.dir).toBe(`~${path.sep}.nemoclaw`);
    expect(nmcIds(doc)).toContain('HMA-NMC-001');
  }, 120_000);

  it('does not run when neither is present', () => {
    expect(scan(target(false), home(false)).nemoClaw).toBeUndefined();
  }, 120_000);

  it('does not run under --no-machine-posture', () => {
    expect(scan(target(true), home(true), ['--no-machine-posture']).nemoClaw).toBeUndefined();
  }, 120_000);

  it('is never in the target findings, score or exit code', () => {
    const dir = target(true);
    const withGroup = scan(dir, home(true));
    const withoutGroup = scan(dir, home(false), ['--no-machine-posture']);
    expect(withGroup.nemoClaw).toBeDefined();
    expect(withGroup.findings.filter((f) => f.checkId.startsWith('HMA-NMC-'))).toEqual([]);
    expect(withGroup.score).toBe(withoutGroup.score);
    expect(withGroup.exitCode).toBe(withoutGroup.exitCode);
  }, 120_000);

  it('the text report prints the group in its own section, outside the score', () => {
    const r = run(target(false), home(true), []);
    const out = `${r.stdout || ''}${r.stderr || ''}`;
    expect(out).toContain('NemoClaw checks (HMA-NMC)');
    expect(out).toContain('Not included in the score above, the findings above, or the exit code.');
    expect(out).toContain('The NemoClaw checks (HMA-NMC) read it');
  }, 120_000);
});
