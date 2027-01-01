// fix-all copies each file Credential Protection rewrites into a backup before
// the write, and records a file it creates, so `rollback` puts the tree back.
//
// Before: fix-all called the plugin's fix with no backup. `rollback` after it
// found no backup for the project, restored nothing and exited 1, with the
// rewritten config file still holding the placeholder.

import { describe, it, expect, beforeAll, afterEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import {
  chmodSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, readlinkSync, realpathSync,
  symlinkSync, writeFileSync,
} from 'node:fs';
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
  return spawnSync('node', [CLI, ...args], { encoding: 'utf8', timeout: 180_000, env: { ...env, OPENA2A_TELEMETRY: env.OPENA2A_TELEMETRY ?? 'off' } });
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

// A file reached through a link is one `rollback` restores only where the link
// stays inside the directory. fix-all asks the same question before it writes:
// a destination outside the directory is not covered by the backup, so it is
// not written.
describe('fix-all and a config file reached through a symbolic link', { timeout: 240_000 }, () => {
  /** A directory outside the scanned one, holding `name` with KEY_B in it. */
  function outside(name: string): { file: string; original: string } {
    const elsewhere = tempDir('hma-fixall-rollback-outside-');
    const file = join(elsewhere, name);
    const original = JSON.stringify({ env: { KEY: KEY_B } }) + '\n';
    writeFileSync(file, original);
    return { file, original };
  }

  it('a directory linked out of the scanned directory: the file in it is not written, is named as FIX-WRITE-FAILED and stays in Remaining Issues', () => {
    const { dir, home, config, original } = fixture();
    const out = outside('mcp.json');
    symlinkSync(join(out.file, '..'), join(dir, '.vscode'));

    const fixed = cli(home, ['fix-all', dir]);

    // Precondition: the run rewrote the file that is inside the directory.
    expect(readFileSync(config, 'utf8')).not.toContain(KEY_A);
    expect(readFileSync(out.file, 'utf8')).toBe(out.original);
    expect(fixed.stdout).toMatch(/FIX-WRITE-FAILED \.vscode\/mcp\.json — \S/);
    const remaining = fixed.stdout.split('Remaining Issues')[1] ?? '';
    expect(remaining).toMatch(/\[CRED-001\] CRITICAL[\s\S]*File: \.vscode\/mcp\.json/);
    expect(fixed.status).toBe(1);

    const rolled = cli(home, ['rollback', dir]);
    expect(readFileSync(config, 'utf8')).toBe(original);
    expect(readFileSync(out.file, 'utf8')).toBe(out.original);
    expect(rolled.status).toBe(0);
  });

  it('a config file that is a link out of the scanned directory: the link and the file it names are left as they are', () => {
    const dir = tempDir('hma-fixall-rollback-');
    const home = tempDir('hma-fixall-rollback-home-');
    const out = outside('settings.json');
    const link = join(dir, 'config.json');
    symlinkSync(out.file, link);

    const fixed = cli(home, ['fix-all', dir]);

    expect(lstatSync(link).isSymbolicLink()).toBe(true);
    expect(readFileSync(out.file, 'utf8')).toBe(out.original);
    expect(fixed.stdout).toMatch(/FIX-WRITE-FAILED config\.json — \S/);
    const remaining = fixed.stdout.split('Remaining Issues')[1] ?? '';
    expect(remaining).toMatch(/\[CRED-001\] CRITICAL[\s\S]*File: config\.json/);
    expect(fixed.status).toBe(1);
    // Nothing was written, so no copy of the outside file is kept either.
    expect(backupRuns(home)).toEqual([]);
  });

  it('an .env.example that is a link out of the scanned directory is not written through', () => {
    const { dir, home, config, original } = fixture();
    const elsewhere = tempDir('hma-fixall-rollback-outside-');
    const theirs = join(elsewhere, 'their.env.example');
    writeFileSync(theirs, '# theirs\nTHEIR_VARIABLE=\n');
    symlinkSync(theirs, join(dir, '.env.example'));

    const fixed = cli(home, ['fix-all', dir]);

    // Precondition: the config file itself was rewritten.
    expect(readFileSync(config, 'utf8')).not.toContain(KEY_A);
    expect(readFileSync(theirs, 'utf8')).toBe('# theirs\nTHEIR_VARIABLE=\n');
    expect(fixed.stdout).toMatch(/FIX-WRITE-FAILED \.env\.example — \S/);

    const rolled = cli(home, ['rollback', dir]);
    expect(readFileSync(config, 'utf8')).toBe(original);
    expect(lstatSync(join(dir, '.env.example')).isSymbolicLink()).toBe(true);
    expect(readFileSync(theirs, 'utf8')).toBe('# theirs\nTHEIR_VARIABLE=\n');
    expect(rolled.status).toBe(0);
  });

  it('a config file that is a link to a file inside the directory: the fix writes the file, the link stays a link, and rollback restores the file', () => {
    const dir = tempDir('hma-fixall-rollback-');
    const home = tempDir('hma-fixall-rollback-home-');
    mkdirSync(join(dir, 'shared'));
    const real = join(dir, 'shared', 'agent-settings.json');
    const original = JSON.stringify({ apiKey: KEY_A }) + '\n';
    writeFileSync(real, original);
    const link = join(dir, 'config.json');
    symlinkSync(join('shared', 'agent-settings.json'), link);

    cli(home, ['fix-all', dir]);

    // Precondition: the fix landed on the file the link names.
    expect(readFileSync(real, 'utf8')).not.toContain(KEY_A);
    expect(lstatSync(link).isSymbolicLink()).toBe(true);

    const rolled = cli(home, ['rollback', dir]);
    expect(readFileSync(real, 'utf8')).toBe(original);
    expect(lstatSync(link).isSymbolicLink()).toBe(true);
    expect(rolled.status).toBe(0);
  });

  // Two listed names, one file: the scan reports the key under both names,
  // and one write removes it from both.
  function linkedPair(): { dir: string; home: string; real: string; link: string; original: string } {
    const dir = tempDir('hma-fixall-rollback-');
    const home = tempDir('hma-fixall-rollback-home-');
    const real = join(dir, 'mcp.json');
    const original = JSON.stringify({ env: { KEY: KEY_A } }) + '\n';
    writeFileSync(real, original);
    const link = join(dir, 'config.json');
    symlinkSync('mcp.json', link);
    return { dir, home, real, link, original };
  }

  it('config.json a link to mcp.json beside it: the key is removed once and neither name keeps a CRED-001 in Remaining Issues', () => {
    const { dir, home, real, link } = linkedPair();

    // Precondition: the scan reports the key under both names.
    const scanned = JSON.parse(cli(home, ['fix-all', dir, '--scan-only', '--json']).stdout);
    const before = scanned.remainingFindings
      .filter((f: { id: string }) => f.id === 'CRED-001')
      .map((f: { filePath?: string }) => f.filePath)
      .sort();
    expect(before).toEqual(['config.json', 'mcp.json']);

    const r = cli(home, ['fix-all', dir, '--json']);
    const payload = JSON.parse(r.stdout);

    const text = readFileSync(real, 'utf8');
    expect(text).not.toContain(KEY_A);
    // Replaced once: one reference where the key was, not a reference rewritten again.
    expect(text.match(/\$\{[A-Z0-9_]+\}/g)).toHaveLength(1);
    expect(lstatSync(link).isSymbolicLink()).toBe(true);
    expect(payload.writeFailures ?? []).toEqual([]);
    const remaining = payload.remainingFindings
      .filter((f: { id: string }) => f.id === 'CRED-001')
      .map((f: { filePath?: string }) => f.filePath);
    expect(remaining).toEqual([]);
    // One file was written, so the backup holds one copy of it.
    const runs = backupRuns(home);
    expect(runs).toHaveLength(1);
    expect(readdirSync(runs[0]).filter((n) => n !== '.manifest.json')).toEqual(['mcp.json']);
  });

  it('config.json a link to mcp.json beside it: the text summary lists no CRED-001 as remaining', () => {
    const { dir, home, real } = linkedPair();

    const r = cli(home, ['fix-all', dir]);

    expect(readFileSync(real, 'utf8')).not.toContain(KEY_A);
    const remaining = (r.stdout.split('Remaining Issues')[1] ?? '').split('Fixes Applied')[0];
    expect(remaining).not.toContain('CRED-001');
    // One key in one file, whatever number of names reach it.
    expect(r.stdout).toContain('Replaced 1 hardcoded credential(s)');
  });

  it('rollback after fixing a linked pair restores the file and leaves the link a link to it', () => {
    const { dir, home, real, link, original } = linkedPair();

    cli(home, ['fix-all', dir]);
    // Precondition: the fix landed.
    expect(readFileSync(real, 'utf8')).not.toContain(KEY_A);

    const rolled = cli(home, ['rollback', dir]);

    expect(readFileSync(real, 'utf8')).toBe(original);
    expect(lstatSync(real).isFile()).toBe(true);
    expect(lstatSync(link).isSymbolicLink()).toBe(true);
    expect(readlinkSync(link)).toBe('mcp.json');
    expect(readFileSync(link, 'utf8')).toBe(original);
    expect(rolled.status).toBe(0);
  });

  // One file under two listed names, holding two keys of one kind on separate
  // lines. Each write replaces one key of a kind, so the write under the first
  // name removes one and the write under the second name removes the other.
  function linkedPairTwoKeys(realName: string, linkName: string): { dir: string; home: string; real: string; link: string; original: string } {
    const dir = tempDir('hma-fixall-rollback-');
    const home = tempDir('hma-fixall-rollback-home-');
    const real = join(dir, realName);
    const original = JSON.stringify({ env: { FIRST: KEY_A, SECOND: KEY_B } }, null, 2) + '\n';
    writeFileSync(real, original);
    const link = join(dir, linkName);
    symlinkSync(realName, link);
    return { dir, home, real, link, original };
  }

  it.each([
    ['config.json a link to mcp.json', 'mcp.json', 'config.json'],
    ['mcp.json a link to config.json', 'config.json', 'mcp.json'],
  ])('%s, two keys of one kind on separate lines: both are removed and neither name keeps a CRED-001 in Remaining Issues', (_title, realName, linkName) => {
    const { dir, home, real, link } = linkedPairTwoKeys(realName, linkName);

    // Precondition: the scan reports each key under both names.
    const scanned = JSON.parse(cli(home, ['fix-all', dir, '--scan-only', '--json']).stdout);
    const before = scanned.remainingFindings
      .filter((f: { id: string }) => f.id === 'CRED-001')
      .map((f: { filePath?: string; line?: number }) => `${f.filePath}:${f.line}`)
      .sort();
    expect(before).toEqual(['config.json:3', 'config.json:4', 'mcp.json:3', 'mcp.json:4']);

    const r = cli(home, ['fix-all', dir, '--json']);
    const payload = JSON.parse(r.stdout);

    // Precondition: both keys are gone from the one file, and the link is a link.
    const text = readFileSync(real, 'utf8');
    expect(text).not.toContain(KEY_A);
    expect(text).not.toContain(KEY_B);
    expect(text.match(/\$\{[A-Z0-9_]+\}/g)).toHaveLength(2);
    expect(lstatSync(link).isSymbolicLink()).toBe(true);
    expect(payload.writeFailures ?? []).toEqual([]);

    const remaining = payload.remainingFindings
      .filter((f: { id: string }) => f.id === 'CRED-001')
      .map((f: { filePath?: string; line?: number }) => `${f.filePath}:${f.line}`);
    expect(remaining).toEqual([]);
    // No critical or high finding is left in this tree, so nothing holds the exit code up.
    expect(payload.remainingFindings.filter((f: { severity: string }) => f.severity === 'critical' || f.severity === 'high')).toEqual([]);
    expect(r.status).toBe(0);
  });

  it('config.json a link to mcp.json, two keys of one kind: the text summary counts two credentials and lists no CRED-001 as remaining', () => {
    const { dir, home, real } = linkedPairTwoKeys('mcp.json', 'config.json');

    const r = cli(home, ['fix-all', dir]);

    // Precondition: both keys are gone.
    const text = readFileSync(real, 'utf8');
    expect(text).not.toContain(KEY_A);
    expect(text).not.toContain(KEY_B);
    const remaining = (r.stdout.split('Remaining Issues')[1] ?? '').split('Fixes Applied')[0];
    expect(remaining).not.toContain('CRED-001');
    // Two keys in one file, whatever number of names reach it.
    expect(r.stdout).toContain('Replaced 2 hardcoded credential(s)');
  });

  it('rollback after a linked pair was written under both names restores the file as it was before the first write', () => {
    const { dir, home, real, link, original } = linkedPairTwoKeys('mcp.json', 'config.json');

    cli(home, ['fix-all', dir]);
    // Precondition: both writes landed, and the backup holds one copy of the one file.
    expect(readFileSync(real, 'utf8')).not.toContain(KEY_A);
    expect(readFileSync(real, 'utf8')).not.toContain(KEY_B);
    const runs = backupRuns(home);
    expect(runs).toHaveLength(1);
    expect(readdirSync(runs[0]).filter((n) => n !== '.manifest.json')).toEqual(['mcp.json']);

    const rolled = cli(home, ['rollback', dir]);

    expect(readFileSync(real, 'utf8')).toBe(original);
    expect(lstatSync(link).isSymbolicLink()).toBe(true);
    expect(readlinkSync(link)).toBe('mcp.json');
    expect(rolled.status).toBe(0);
  });

  it('a later-listed name linked to an earlier one: .mcp.json a link to config.json is cleaned by the one write', () => {
    const dir = tempDir('hma-fixall-rollback-');
    const home = tempDir('hma-fixall-rollback-home-');
    const real = join(dir, 'config.json');
    writeFileSync(real, JSON.stringify({ apiKey: KEY_A }) + '\n');
    const link = join(dir, '.mcp.json');
    symlinkSync('config.json', link);

    const payload = JSON.parse(cli(home, ['fix-all', dir, '--json']).stdout);

    expect(readFileSync(real, 'utf8')).not.toContain(KEY_A);
    expect(lstatSync(link).isSymbolicLink()).toBe(true);
    expect(payload.remainingFindings.filter((f: { id: string }) => f.id === 'CRED-001')).toEqual([]);
  });
});

describe('fix-all says where the copies of the rewritten files are', { timeout: 240_000 }, () => {
  it('the summary names the backup that holds each rewritten file with its credentials, and how to remove it', () => {
    const { dir, home, original } = fixture();

    const r = cli(home, ['fix-all', dir]);

    const runs = backupRuns(home);
    expect(runs).toHaveLength(1);
    // What the summary says is so: the copy holds the key.
    expect(readFileSync(join(runs[0], 'config.json'), 'utf8')).toBe(original);
    expect(r.stdout).toContain('A copy of each rewritten file, with its credentials, is kept in the backup store');
    expect(r.stdout).toContain(realpathSync(runs[0]));
    // How to remove it: the directory named above is the thing to delete, and
    // `backups` prints the command for the whole store.
    expect(r.stdout).toContain('To remove the copies: set each value in the environment, then delete that directory.');
    expect(r.stdout).toMatch(/backups lists each backup store with the command that deletes it/);
    expect(r.stdout).not.toContain('stores nothing');
  });

  it('--json names the backup directory that holds the rewritten files, and null when no backup was kept', () => {
    const { dir, home, original } = fixture();

    const fixed = JSON.parse(cli(home, ['fix-all', dir, '--json']).stdout);

    const runs = backupRuns(home);
    expect(runs).toHaveLength(1);
    expect(readFileSync(join(runs[0], 'config.json'), 'utf8')).toBe(original);
    expect(fixed.backup).toEqual({ path: expect.any(String), holdsRewrittenFiles: true });
    expect(realpathSync(fixed.backup.path)).toBe(realpathSync(runs[0]));

    // A second run finds nothing to rewrite, keeps no backup and says so.
    const again = JSON.parse(cli(home, ['fix-all', dir, '--json']).stdout);
    expect(backupRuns(home)).toHaveLength(1);
    expect(again.backup).toBeNull();

    const scanned = JSON.parse(cli(home, ['fix-all', dir, '--scan-only', '--json']).stdout);
    expect(scanned.backup).toBeNull();
  });

  it('a tree with a symbolic link in it: the summary names the backup that holds the linked file', () => {
    const dir = tempDir('hma-fixall-rollback-');
    const home = tempDir('hma-fixall-rollback-home-');
    const original = JSON.stringify({ env: { KEY: KEY_A } }) + '\n';
    writeFileSync(join(dir, 'mcp.json'), original);
    symlinkSync('mcp.json', join(dir, 'config.json'));

    const r = cli(home, ['fix-all', dir]);

    const runs = backupRuns(home);
    expect(runs).toHaveLength(1);
    expect(readFileSync(join(runs[0], 'mcp.json'), 'utf8')).toBe(original);
    expect(r.stdout).toContain('with its credentials');
    expect(r.stdout).toContain(realpathSync(runs[0]));
  });
});

// A file is copied before its write. When the filesystem then refuses the
// write, the copy records no change, and a run that changed nothing leaves no
// backup: `rollback` undoes the newest run.
describe('fix-all and a write the filesystem refuses after the copy', { timeout: 240_000 }, () => {
  function lockedMcp(dir: string): { refused: string; refusedOriginal: string } {
    mkdirSync(join(dir, '.vscode'));
    const refused = join(dir, '.vscode', 'mcp.json');
    const refusedOriginal = JSON.stringify({ env: { KEY: KEY_B } }) + '\n';
    writeFileSync(refused, refusedOriginal);
    chmodSync(join(dir, '.vscode'), 0o555);
    lockedDirs.push(join(dir, '.vscode'));
    return { refused, refusedOriginal };
  }

  it('the only file was refused: no backup is left, and the summary names none to undo', () => {
    const dir = tempDir('hma-fixall-rollback-');
    const home = tempDir('hma-fixall-rollback-home-');
    const { refused, refusedOriginal } = lockedMcp(dir);

    const fixed = cli(home, ['fix-all', dir]);

    // Precondition: the write was tried and refused.
    expect(fixed.stdout).toMatch(/FIX-WRITE-FAILED \.vscode\/mcp\.json — \S/);
    expect(readFileSync(refused, 'utf8')).toBe(refusedOriginal);
    expect(backupRuns(home)).toEqual([]);
    expect(fixed.stdout).not.toContain('Undo:');
  });

  it('rollback after such a run undoes the fix before it', () => {
    const { dir, home, config, original } = fixture();
    cli(home, ['fix-all', dir]);
    // Precondition: the first run rewrote the file and kept one backup.
    expect(readFileSync(config, 'utf8')).not.toContain(KEY_A);
    expect(backupRuns(home)).toHaveLength(1);

    const { refused, refusedOriginal } = lockedMcp(dir);
    cli(home, ['fix-all', dir]);
    expect(readFileSync(refused, 'utf8')).toBe(refusedOriginal);
    expect(backupRuns(home)).toHaveLength(1);

    const rolled = cli(home, ['rollback', dir]);
    expect(readFileSync(config, 'utf8')).toBe(original);
    expect(rolled.status).toBe(0);
  });
});
