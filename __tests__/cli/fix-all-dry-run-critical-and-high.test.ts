import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { writeFileSync, mkdirSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { assertDistFreshIfPresent } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

/**
 * #504: `fix-all --dry-run` and `fix-all --scan-only` both leave the tree as
 * it was, so both exit 1 while a critical or high finding remains, as
 * `fix-all --help` states.
 *
 * The parity suite next to this one uses CRITICAL config-file credentials
 * only. This one uses a tree with CRITICAL and HIGH findings of every kind
 * fix-all reports:
 *
 *   - `.env` holding a key: CRED-001, CRITICAL, auto-fixable;
 *   - `src/config.ts` holding a key: CRED-005, CRITICAL, reported only;
 *     fix-all does not rewrite source files;
 *   - `HEARTBEAT.md`, unsigned and unpinned: HEARTBEAT-002/003, HIGH,
 *     auto-fixable.
 *
 * Every auto-fixable finding gets a "would fix" preview under --dry-run, and
 * none of those previews may count as a fix.
 */

const CLI = join(__dirname, '..', '..', 'dist', 'cli.js');

// Below the catalog's length threshold a key is not matched, the fixture
// carries no finding, and every exit-code comparison passes vacuously. The
// control tests below fail loudly if that ever happens.
const ENV_KEY = `sk-ant-api03-${'E'.repeat(95)}`;
const SOURCE_KEY = `sk-ant-api03-${'S'.repeat(95)}`;
const SOURCE_TEXT = `export const anthropicKey = '${SOURCE_KEY}';\n`;

function makeCriticalAndHigh(): string {
  const dir = tempDir('hma-504-crit-high-');
  mkdirSync(join(dir, 'src'), { recursive: true });
  writeFileSync(join(dir, '.gitignore'), 'node_modules/\n');
  writeFileSync(join(dir, 'package.json'), '{"name":"p","version":"1.0.0"}\n');
  writeFileSync(join(dir, '.env'), `ANTHROPIC_API_KEY=${ENV_KEY}\n`);
  writeFileSync(join(dir, 'src', 'config.ts'), SOURCE_TEXT);
  writeFileSync(join(dir, 'HEARTBEAT.md'), '# Heartbeat\n\nCheck the queue every five minutes.\n');
  return dir;
}

function makeHighOnly(): string {
  const dir = tempDir('hma-504-high-');
  writeFileSync(join(dir, '.gitignore'), 'node_modules/\n');
  writeFileSync(join(dir, 'package.json'), '{"name":"h","version":"1.0.0"}\n');
  writeFileSync(join(dir, 'HEARTBEAT.md'), '# Heartbeat\n\nCheck the queue every five minutes.\n');
  return dir;
}

// #534: fix-all may write an identity into the user store; never the
// developer's own ~/.opena2a.
let ISOLATED_HOME = '';
beforeAll(() => {
  assertDistFreshIfPresent();
  ISOLATED_HOME = tempDir('hma-isolated-home-');
});

function run(dir: string, ...args: string[]) {
  const res = spawnSync(process.execPath, [CLI, 'fix-all', dir, ...args], {
    encoding: 'utf-8',
    timeout: 180_000,
    env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: ISOLATED_HOME, OPENA2A_HOME: ISOLATED_HOME },
  });
  return { status: res.status, stdout: res.stdout ?? '', stderr: res.stderr ?? '' };
}

/** Every file of the tree with its SHA-256, so "writes nothing" covers new files too. */
function snapshot(dir: string): Record<string, string> {
  const out: Record<string, string> = {};
  const walk = (d: string) => {
    for (const name of readdirSync(d)) {
      const p = join(d, name);
      if (statSync(p).isDirectory()) walk(p);
      else out[relative(dir, p)] = createHash('sha256').update(readFileSync(p)).digest('hex');
    }
  };
  walk(dir);
  return out;
}

interface FixAllJson {
  mode: string;
  remainingIssues: number;
  remainingFindings: Array<{ id: string; severity: string; filePath?: string }>;
}

describe('#504 fix-all --dry-run gates like --scan-only on critical and high findings', () => {
  it('the fixture carries critical and high findings, including a credential in source', () => {
    const { status, stdout } = run(makeCriticalAndHigh(), '--scan-only', '--json');
    const payload = JSON.parse(stdout) as FixAllJson;
    const ids = payload.remainingFindings.map((f) => `${f.id}:${f.severity}`);
    expect(ids).toContain('CRED-001:critical');
    expect(ids).toContain('CRED-005:critical');
    expect(ids).toContain('HEARTBEAT-002:high');
    expect(ids).toContain('HEARTBEAT-003:high');
    expect(payload.remainingFindings.find((f) => f.id === 'CRED-005')?.filePath).toBe('src/config.ts');
    expect(status).toBe(1);
  });

  it('text output: --dry-run and --scan-only return the same exit code, 1', () => {
    const scanOnly = run(makeCriticalAndHigh(), '--scan-only');
    const dryRun = run(makeCriticalAndHigh(), '--dry-run');
    expect(scanOnly.status).toBe(1);
    expect(dryRun.status).toBe(scanOnly.status);
  });

  it('--json: --dry-run and --scan-only return the same exit code and the same remaining findings', () => {
    const scanOnly = run(makeCriticalAndHigh(), '--scan-only', '--json');
    const dryRun = run(makeCriticalAndHigh(), '--dry-run', '--json');
    expect(scanOnly.status).toBe(1);
    expect(dryRun.status).toBe(scanOnly.status);

    const key = (p: FixAllJson) =>
      p.remainingFindings.map((f) => `${f.id}:${f.severity}:${f.filePath ?? ''}`).sort();
    const a = JSON.parse(scanOnly.stdout) as FixAllJson;
    const b = JSON.parse(dryRun.stdout) as FixAllJson;
    expect(b.mode).toBe('dry-run');
    expect(key(b)).toEqual(key(a));
    expect(b.remainingIssues).toBe(a.remainingIssues);
  });

  it('a tree with only HIGH findings exits 1 in both modes', () => {
    const scanOnly = run(makeHighOnly(), '--scan-only');
    const dryRun = run(makeHighOnly(), '--dry-run');
    expect(scanOnly.stdout).toMatch(/\[HEARTBEAT-00[23]\] HIGH/);
    expect(scanOnly.status).toBe(1);
    expect(dryRun.status).toBe(scanOnly.status);
  });

  it('--dry-run still previews the fixes and writes nothing to the tree', () => {
    const dir = makeCriticalAndHigh();
    const before = snapshot(dir);
    const { stdout } = run(dir, '--dry-run');
    expect(stdout).toMatch(/Fixes Available \(dry-run\)/);
    expect(stdout).toMatch(/\[CRED-005\] CRITICAL/);
    expect(snapshot(dir)).toEqual(before);
  });

  it('a fixing run reports the source credential, exits 1 and leaves the source file as it was', () => {
    const dir = makeCriticalAndHigh();
    const { status, stdout } = run(dir, '--json');
    const payload = JSON.parse(stdout) as FixAllJson;
    expect(payload.remainingFindings.some((f) => f.id === 'CRED-005' && f.severity === 'critical')).toBe(true);
    expect(status).toBe(1);
    expect(readFileSync(join(dir, 'src', 'config.ts'), 'utf-8')).toBe(SOURCE_TEXT);
  });
});
