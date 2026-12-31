/**
 * The failed SANDBOX-001 record names its fix: the Dockerfile to create, the
 * user it runs the agent as and what to mount into the container.
 *
 * The text is fixed. The record keeps the severity, file and message it had,
 * and `fixable` stays false: `secure --fix` does not write a Dockerfile.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { getCheckDefinition } from '../../src/hardening/check-definitions';
import type { SecurityFinding } from '../../src/hardening/security-check';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const SCAN_TIMEOUT = 120_000;
const CLI = path.join(__dirname, '..', '..', 'dist', 'cli.js');

const FIX =
  'Create a Dockerfile that runs the agent as a non-root user (a USER line that names an unprivileged account), ' +
  'and when you start the container mount only the paths the agent needs, read-only (:ro) where it does not write to them.';

const API_PKG = JSON.stringify({ name: 'srv', version: '1.0.0', dependencies: { express: '4.19.2' } });

function tree(files: Record<string, string>): string {
  const dir = tempDir('hma-sandbox001-fix-');
  for (const [rel, content] of Object.entries(files)) {
    fs.writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}

function only(findings: SecurityFinding[] | undefined, checkId: string): SecurityFinding {
  const records = (findings ?? []).filter((f) => f.checkId === checkId);
  expect(records).toHaveLength(1);
  return records[0];
}

function expectTheAdvisoryWithItsFix(f: SecurityFinding): void {
  expect(f).toMatchObject({
    passed: false,
    severity: 'medium',
    file: 'Dockerfile',
    message: 'Consider running in Docker containers for isolation',
    fixable: false,
    fix: FIX,
  });
}

function cli(args: string[]): { status: number | null; out: string; err: string } {
  const res = spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf-8',
    timeout: 240_000,
    env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: tempDir('hma-home-') },
  });
  return { status: res.status, out: res.stdout ?? '', err: res.stderr ?? '' };
}

describe('the failed SANDBOX-001 record carries its fix', () => {
  it('a tree with no container file: the record has the fix beside the fields it had', async () => {
    const result = await new HardeningScanner().scan({ targetDir: tree({ 'package.json': API_PKG }) });
    expectTheAdvisoryWithItsFix(only(result.findings, 'SANDBOX-001'));
  }, SCAN_TIMEOUT);

  it.each([
    ['Dockerfile', 'FROM node:20\nUSER app\n'],
    ['docker-compose.yml', 'services:\n  a:\n    image: node:20\n'],
    ['docker-compose.yaml', 'services:\n  a:\n    image: node:20\n'],
  ])('with %s in the tree the record passes and carries no fix', async (file, content) => {
    const result = await new HardeningScanner().scan({ targetDir: tree({ 'package.json': API_PKG, [file]: content }) });
    const f = only(result.allFindings, 'SANDBOX-001');
    expect(f.passed).toBe(true);
    expect(f.fix).toBeUndefined();
  }, SCAN_TIMEOUT);

  it('the Dockerfile the fix describes is measured as a pass by SANDBOX-001 and by SANDBOX-002', async () => {
    const result = await new HardeningScanner().scan({
      targetDir: tree({ 'package.json': API_PKG, Dockerfile: 'FROM node:20\nWORKDIR /app\nCOPY . .\nUSER node\nCMD ["node", "server.js"]\n' }),
    });
    expect(only(result.allFindings, 'SANDBOX-001').passed).toBe(true);
    expect(only(result.allFindings, 'SANDBOX-002').passed).toBe(true);
  }, SCAN_TIMEOUT);

  it('the check definition states the same fix as the record', () => {
    expect(getCheckDefinition('SANDBOX-001')?.fix).toBe(FIX);
  });
});

describe('secure and explain print the SANDBOX-001 fix (CLI)', { timeout: 300_000 }, () => {
  beforeAll(assertDistFresh);

  const STATIC = ['--ci', '--static-only', '--no-contribute', '--no-machine-posture'];

  it('json: the failed record has the fix', () => {
    const res = cli(['secure', ...STATIC, '--format', 'json', tree({ 'package.json': API_PKG })]);
    const body = JSON.parse(res.out.slice(res.out.indexOf('{')));
    expectTheAdvisoryWithItsFix(only(body.findings as SecurityFinding[], 'SANDBOX-001'));
  });

  it('oasb-1 --verbose: control 9.4 prints the fix of its failing record', () => {
    const res = cli(['secure', tree({ 'package.json': API_PKG }), '-b', 'oasb-1', '-l', 'L2', '--verbose', '--static-only', '--no-machine-posture']);
    const lines = res.out.split('\n');
    const start = lines.findIndex((l) => l.includes('[-] 9.4: Sandboxing'));
    expect(start, res.out).toBeGreaterThanOrEqual(0);
    expect(lines.slice(start + 1, start + 5).map((l) => l.trim()), res.out).toContain(`Fix: ${FIX}`);
  });

  it('explain SANDBOX-001 prints the fix', () => {
    const res = cli(['explain', 'SANDBOX-001']);
    expect(res.status, res.err).toBe(0);
    const fix = res.out.split('\n').find((l) => /^\s*Fix: /.test(l));
    expect(fix, res.out).toContain('Create a Dockerfile that runs the agent as a non-root user');
    expect(res.out).not.toContain('No fix is recorded for this check');
  });
});
