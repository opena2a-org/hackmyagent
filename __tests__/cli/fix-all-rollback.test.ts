/**
 * `fix-all` rewrote files with no backup, so `rollback` after it failed with
 * "No backup found". It now takes the backup `secure --fix` takes before any
 * write, and `rollback` restores the files and exits 0.
 *
 * RED-ON-BASE: on d2da6ebb `rollback` after `fix-all` exits non-zero and the
 * redacted config stays redacted.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFresh);

// A credential-shaped value built at run time, so no key sits in the source.
function syntheticKey(): string {
  const alpha = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  let seed = 11;
  let body = '';
  for (let i = 0; i < 52; i++) {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    body += alpha[seed % alpha.length];
  }
  return `sk-${body}`;
}

function files(dir: string, base = dir): Record<string, string> {
  const out: Record<string, string> = {};
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, entry.name);
    if (entry.isDirectory()) Object.assign(out, files(p, base));
    else out[path.relative(base, p).split(path.sep).join('/')] = fs.readFileSync(p, 'utf8');
  }
  return out;
}

function run(args: string[], home: string) {
  const r = spawnSync(process.execPath, [BUILT_CLI, ...args], {
    encoding: 'utf8',
    timeout: 180_000,
    maxBuffer: 64 * 1024 * 1024,
    env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: home, OPENA2A_HOME: home },
  });
  return { status: r.status, out: String(r.stdout ?? '') + String(r.stderr ?? '') };
}

describe('fix-all keeps a backup that rollback restores', { timeout: 600_000 }, () => {
  it('RED-ON-BASE: rollback after fix-all restores every original file and exits 0', () => {
    const home = fs.realpathSync(tempDir('hma-fixall-rb-home-'));
    const dir = fs.realpathSync(tempDir('hma-fixall-rb-'));
    fs.writeFileSync(path.join(dir, 'package.json'), '{"name":"p","version":"1.0.0"}\n');
    fs.writeFileSync(path.join(dir, 'SKILL.md'), '---\nname: p\ndescription: root skill\n---\n# P\nhello\n');
    fs.writeFileSync(path.join(dir, 'config.json'), JSON.stringify({ apiKey: syntheticKey() }, null, 2) + '\n');
    const before = files(dir);

    const fix = run(['fix-all', dir], home);
    expect(fix.status, fix.out).toBe(0);
    // The fix ran: the credential was replaced and new files were written.
    expect(fs.readFileSync(path.join(dir, 'config.json'), 'utf8')).not.toContain(syntheticKey());
    expect(files(dir)).not.toEqual(before);
    expect(fix.out).toContain('Backup taken before any write.');
    expect(fix.out).toContain(`hackmyagent rollback ${dir}`);

    const rollback = run(['rollback', dir], home);
    expect(rollback.out).not.toContain('No backup found');
    expect(rollback.status, rollback.out).toBe(0);
    expect(rollback.out).toContain('Rollback complete');
    expect(files(dir)).toEqual(before);
  });

  it('a run that changes nothing keeps no backup, so rollback still undoes the run before it', () => {
    const home = fs.realpathSync(tempDir('hma-fixall-rb-home-'));
    const dir = fs.realpathSync(tempDir('hma-fixall-rb-'));
    fs.writeFileSync(path.join(dir, 'config.json'), JSON.stringify({ apiKey: syntheticKey() }, null, 2) + '\n');
    const before = files(dir);

    expect(run(['fix-all', dir], home).status).toBe(0);
    const second = run(['fix-all', dir], home);
    expect(second.out).toContain('This run changed no file, so it kept no backup.');

    const rollback = run(['rollback', dir], home);
    expect(rollback.status, rollback.out).toBe(0);
    expect(files(dir)).toEqual(before);
  });

  it('--dry-run and --scan-only take no backup', () => {
    for (const flag of ['--dry-run', '--scan-only']) {
      const home = fs.realpathSync(tempDir('hma-fixall-rb-home-'));
      const dir = fs.realpathSync(tempDir('hma-fixall-rb-'));
      fs.writeFileSync(path.join(dir, 'config.json'), JSON.stringify({ apiKey: syntheticKey() }, null, 2) + '\n');
      run(['fix-all', dir, flag], home);
      expect(fs.existsSync(path.join(home, 'backups')), `${flag} took a backup`).toBe(false);
    }
  });
});
