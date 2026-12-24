// fix-all copies each file Credential Protection rewrites into a backup before
// the write, and records a file it creates, so `rollback` puts the tree back.
//
// Before: fix-all called the plugin's fix with no backup. `rollback` after it
// found no backup for the project, restored nothing and exited 1, with the
// rewritten config file still holding the placeholder.

import { describe, it, expect, beforeAll, afterEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { assertDistFreshIfPresent } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFreshIfPresent);

const REPO_ROOT = join(__dirname, '..', '..');
const CLI = join(REPO_ROOT, 'dist', 'cli.js');

// Built at run time so this file holds no credential-shaped literal.
const KEY_A = ['sk', '-ant-api03-', 'a'.repeat(30)].join('');
const KEY_B = ['sk', '-ant-api03-', 'b'.repeat(30)].join('');

const lockedDirs: string[] = [];
afterEach(() => {
  for (const d of lockedDirs.splice(0)) chmodSync(d, 0o755);
});

/** One user home per fixture: fix-all and rollback must find the same backup store. */
function cli(home: string, args: string[], extraEnv: Record<string, string> = {}) {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    NO_COLOR: '1',
    OPENA2A_TELEMETRY: 'off',
    HOME: home,
    OPENA2A_HOME: home,
    ...extraEnv,
  };
  // The store is the one under this fixture's home unless a test names another.
  if (!('HMA_BACKUP_HOME' in extraEnv)) delete env.HMA_BACKUP_HOME;
  return spawnSync('node', [CLI, ...args], { encoding: 'utf8', timeout: 180_000, env });
}

/** The run directories the backup store under `home` holds, over every project. */
function backupRuns(home: string): string[] {
  const root = join(home, 'backups');
  if (!existsSync(root)) return [];
  const runs: string[] = [];
  for (const project of readdirSync(root, { withFileTypes: true })) {
    if (!project.isDirectory()) continue;
    for (const run of readdirSync(join(root, project.name), { withFileTypes: true })) {
      if (run.isDirectory()) runs.push(join(root, project.name, run.name));
    }
  }
  return runs;
}

function fixture(): { dir: string; home: string; config: string; original: string } {
  const dir = tempDir('hma-fixall-rollback-');
  const home = tempDir('hma-fixall-rollback-home-');
  const config = join(dir, 'config.json');
  const original = JSON.stringify({ apiKey: KEY_A }) + '\n';
  writeFileSync(config, original);
  return { dir, home, config, original };
}

describe('fix-all backs up what Credential Protection writes', { timeout: 240_000 }, () => {
  it('rollback after fix-all restores the rewritten config file and exits 0', () => {
    const { dir, home, config, original } = fixture();

    const fixed = cli(home, ['fix-all', dir]);
    // Precondition: the fix rewrote the file and created `.env.example`.
    expect(readFileSync(config, 'utf8')).not.toContain(KEY_A);
    expect(existsSync(join(dir, '.env.example'))).toBe(true);
    expect(fixed.stdout).toContain('rollback');

    const rolled = cli(home, ['rollback', dir]);
    expect(rolled.stdout).toContain('Rollback complete');
    expect(readFileSync(config, 'utf8')).toBe(original);
    // Created by the fix, so removed by the rollback.
    expect(existsSync(join(dir, '.env.example'))).toBe(false);
    expect(rolled.status).toBe(0);
  });

  it('rollback puts back an .env.example the fix replaced, and does not remove it', () => {
    const { dir, home, config, original } = fixture();
    const example = join(dir, '.env.example');
    writeFileSync(example, '# mine\nMY_OWN_VARIABLE=\n');

    cli(home, ['fix-all', dir]);
    // Precondition: the fix replaced the file.
    expect(readFileSync(example, 'utf8')).not.toContain('MY_OWN_VARIABLE');

    const rolled = cli(home, ['rollback', dir]);
    expect(readFileSync(example, 'utf8')).toBe('# mine\nMY_OWN_VARIABLE=\n');
    expect(readFileSync(config, 'utf8')).toBe(original);
    expect(rolled.status).toBe(0);
  });

  it('a file the backup cannot be started for is not written, is named as FIX-WRITE-FAILED and stays in Remaining Issues', () => {
    const { dir, home, config, original } = fixture();
    // The backup store root is a file, so no run directory can be made in it.
    const blocked = join(tempDir('hma-fixall-rollback-store-'), 'not-a-directory');
    writeFileSync(blocked, 'x');

    const r = cli(home, ['fix-all', dir], { HMA_BACKUP_HOME: blocked });

    expect(readFileSync(config, 'utf8')).toBe(original);
    expect(existsSync(join(dir, '.env.example'))).toBe(false);
    expect(r.stdout).toMatch(/FIX-WRITE-FAILED config\.json — \S/);
    const remaining = r.stdout.split('Remaining Issues')[1] ?? '';
    expect(remaining).toMatch(/\[CRED-001\] CRITICAL[\s\S]*File: config\.json/);
    expect(r.status).toBe(1);
  });

  it('--json lists the file the backup refused in writeFailures and keeps its finding', () => {
    const { dir, home, config, original } = fixture();
    const blocked = join(tempDir('hma-fixall-rollback-store-'), 'not-a-directory');
    writeFileSync(blocked, 'x');

    const r = cli(home, ['fix-all', dir, '--json'], { HMA_BACKUP_HOME: blocked });
    const payload = JSON.parse(r.stdout);

    expect(readFileSync(config, 'utf8')).toBe(original);
    expect(payload.writeFailures).toEqual([
      expect.objectContaining({ checkId: 'FIX-WRITE-FAILED', file: 'config.json' }),
    ]);
    expect(payload.writeFailures[0].reason).toContain('backup');
    expect(payload.remainingFindings.map((f: { id: string; filePath?: string }) => `${f.id} ${f.filePath}`))
      .toContain('CRED-001 config.json');
    expect(r.status).toBe(1);
  });

  it('one file refused by the filesystem among two: rollback restores the one that was written', () => {
    const { dir, home, config, original } = fixture();
    mkdirSync(join(dir, '.vscode'));
    const refused = join(dir, '.vscode', 'mcp.json');
    const refusedOriginal = JSON.stringify({ env: { KEY: KEY_B } }) + '\n';
    writeFileSync(refused, refusedOriginal);
    chmodSync(join(dir, '.vscode'), 0o555);
    lockedDirs.push(join(dir, '.vscode'));

    const fixed = cli(home, ['fix-all', dir]);
    // Precondition: one written, one refused.
    expect(readFileSync(config, 'utf8')).not.toContain(KEY_A);
    expect(readFileSync(refused, 'utf8')).toBe(refusedOriginal);
    expect(fixed.stdout).toMatch(/FIX-WRITE-FAILED \.vscode\/mcp\.json — \S/);

    chmodSync(join(dir, '.vscode'), 0o755);
    const rolled = cli(home, ['rollback', dir]);
    expect(readFileSync(config, 'utf8')).toBe(original);
    expect(readFileSync(refused, 'utf8')).toBe(refusedOriginal);
    expect(rolled.status).toBe(0);
  });

  it.each([['--dry-run'], ['--scan-only']])('%s takes no backup and leaves the file as it is', (flag) => {
    const { dir, home, config, original } = fixture();

    const r = cli(home, ['fix-all', dir, flag]);

    // Precondition: the run saw the credential.
    expect(r.stdout).toContain('CRED-001');
    expect(readFileSync(config, 'utf8')).toBe(original);
    expect(backupRuns(home)).toEqual([]);
  });

  it('a run with nothing to rewrite leaves no backup behind', () => {
    const dir = tempDir('hma-fixall-rollback-clean-');
    const home = tempDir('hma-fixall-rollback-home-');
    writeFileSync(join(dir, 'config.json'), JSON.stringify({ name: 'clean' }) + '\n');

    cli(home, ['fix-all', dir]);

    expect(backupRuns(home)).toEqual([]);
  });
});
