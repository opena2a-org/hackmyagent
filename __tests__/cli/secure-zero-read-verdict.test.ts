/**
 * A `secure` scan that read no file gives no verdict: the Verdict line says so
 * and the run exits 2 (not measured), with and without --ci. A tree with one
 * readable file keeps its band sentence and exit 0. A `--scan-history` pass
 * that read commits of an empty tree has read something, and is settled on
 * what it found (see secure-scan-history.test.ts for its exit 1 and exit 0).
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFreshIfPresent, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFreshIfPresent);

let root: string;
let home: string;
let empty: string;
let oneFile: string;

beforeAll(() => {
  root = tempDir('hma-secure-zero-read-');
  home = tempDir('hma-secure-zero-read-home-');
  empty = path.join(root, 'empty');
  fs.mkdirSync(empty);
  oneFile = path.join(root, 'one-file');
  fs.mkdirSync(oneFile);
  fs.writeFileSync(path.join(oneFile, 'README.md'), '# fixture\n');
});

afterAll(() => {
  for (const d of [root, home]) {
    try { fs.rmSync(d, { recursive: true, force: true }); } catch { /* best effort */ }
  }
});

function run(args: string[]) {
  const r = spawnSync(process.execPath, [CLI, 'secure', ...args, '--no-machine-posture', '--static-only'], {
    encoding: 'utf8',
    timeout: 240_000,
    maxBuffer: 64 * 1024 * 1024,
    env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: home },
  });
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

describe('secure over a scan that read no file', { timeout: 600_000 }, () => {
  it('--ci: the Verdict line is inconclusive and the exit is 2', () => {
    const r = run([empty, '--ci']);
    expect(r.status).toBe(2);
    expect(r.stdout).toMatch(/Verdict\s+Inconclusive\. No file was read from /);
    expect(r.stdout).not.toContain('Usable with caveats');
  });

  it('without --ci: the same verdict and exit', () => {
    const r = run([empty]);
    expect(r.status).toBe(2);
    expect(r.stdout).toMatch(/Verdict\s+Inconclusive\./);
  });

  it('--json: exit 2, not measured, no verdict, and the reason on stderr', () => {
    const r = run([empty, '--json']);
    expect(r.status).toBe(2);
    const doc = JSON.parse(r.stdout.slice(r.stdout.indexOf('{')));
    expect(doc.exitCode).toBe(2);
    expect(doc.measured).toBe(false);
    expect(doc.verdict).toBeNull();
    expect(doc.coverage.filesExamined).toBe(0);
    expect(r.stderr).toMatch(/No file was read from .*, so no verdict can be given\. Exit code 2 \(not measured\)\./);
  });

  it('--format sarif: exit 2', () => {
    const r = run([empty, '--format', 'sarif']);
    expect(r.status).toBe(2);
    expect(r.stderr).toMatch(/No file was read from /);
  });

  it('a tree with one readable file is unchanged: a band sentence, exit 0', () => {
    const r = run([oneFile, '--ci']);
    expect(r.status).toBe(0);
    expect(r.stdout).not.toContain('Inconclusive');
    expect(r.stdout).toMatch(/Verdict\s+\S/);
  });
});
