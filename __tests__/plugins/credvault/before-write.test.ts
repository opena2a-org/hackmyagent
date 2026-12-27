// Credential Protection asks `beforeWrite` before each file it writes. A file
// the caller refuses is not written, is reported through `onWriteFailed`, and
// keeps its finding. `fix-all` answers the question with its backup.

import { describe, it, expect } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { CredVaultPlugin } from '../../../src/plugins/credvault';
import { findingResolved } from '../../../src/plugins/core';
import type { FixOptions } from '../../../src/plugins/core';
import { tempDir } from '../../helpers/temp-dir';

const KEY_A = ['sk', '-ant-api03-', 'a'.repeat(30)].join('');
const KEY_B = ['sk', '-ant-api03-', 'b'.repeat(30)].join('');

function twoFiles(): { dir: string; config: string; mcp: string } {
  const dir = tempDir('credvault-before-write-');
  const config = path.join(dir, 'config.json');
  const mcp = path.join(dir, 'mcp.json');
  fs.writeFileSync(config, JSON.stringify({ apiKey: KEY_A }));
  fs.writeFileSync(mcp, JSON.stringify({ key: KEY_B }));
  // Holds no credential, so no fix writes it.
  fs.writeFileSync(path.join(dir, 'package.json'), '{"name":"x","version":"1.0.0"}\n');
  return { dir, config, mcp };
}

async function fix(dir: string, options: FixOptions) {
  const plugin = new CredVaultPlugin();
  await plugin.init();
  const findings = await plugin.scan(dir);
  const failures: Array<{ file: string; reason: string }> = [];
  const remediations = await plugin.fix(dir, {
    onWriteFailed: (file, reason) => failures.push({ file, reason }),
    ...options,
  });
  const remaining = findings.filter((f) => !findingResolved(f, remediations));
  return { remediations, remaining, failures };
}

describe('Credential Protection asks before each write', () => {
  it('asks once for each file it writes, before the file changes, and for no other file', async () => {
    const { dir, config, mcp } = twoFiles();
    const asked: Array<{ file: string; unchanged: boolean }> = [];

    const { remaining } = await fix(dir, {
      beforeWrite: async (file) => {
        const key = file === config ? KEY_A : KEY_B;
        asked.push({
          file,
          unchanged: file.endsWith('.env.example') ? !fs.existsSync(file) : fs.readFileSync(file, 'utf-8').includes(key),
        });
        return null;
      },
    });

    expect(asked.map((a) => a.file).sort()).toEqual([path.join(dir, '.env.example'), config, mcp].sort());
    expect(asked.every((a) => a.unchanged)).toBe(true);
    expect(fs.readFileSync(config, 'utf-8')).not.toContain(KEY_A);
    expect(fs.readFileSync(mcp, 'utf-8')).not.toContain(KEY_B);
    expect(remaining.filter((f) => f.id === 'CRED-001')).toEqual([]);
  });

  it('a refused file is not written, is reported with the reason, and keeps its finding', async () => {
    const { dir, config, mcp } = twoFiles();

    const { remaining, failures, remediations } = await fix(dir, {
      beforeWrite: async (file) => (file === mcp ? 'no copy could be kept' : null),
    });

    expect(fs.readFileSync(mcp, 'utf-8')).toContain(KEY_B);
    expect(fs.readFileSync(config, 'utf-8')).not.toContain(KEY_A);
    expect(failures).toEqual([{ file: mcp, reason: 'no copy could be kept' }]);
    expect(remaining.filter((f) => f.id === 'CRED-001').map((f) => f.filePath)).toEqual(['mcp.json']);
    expect(remediations.flatMap((r) => r.filesModified)).not.toContain('mcp.json');
  });

  it('every file refused: nothing is written, .env.example is not created, every finding stays', async () => {
    const { dir, config, mcp } = twoFiles();

    const { remaining, failures, remediations } = await fix(dir, {
      beforeWrite: async () => 'no backup could be started',
    });

    expect(fs.readFileSync(config, 'utf-8')).toContain(KEY_A);
    expect(fs.readFileSync(mcp, 'utf-8')).toContain(KEY_B);
    expect(fs.existsSync(path.join(dir, '.env.example'))).toBe(false);
    expect(failures.map((f) => f.file).sort()).toEqual([config, mcp].sort());
    expect(remaining.filter((f) => f.id === 'CRED-001')).toHaveLength(2);
    expect(remediations).toEqual([]);
  });

  it('a guard that throws refuses the write', async () => {
    const { dir, config } = twoFiles();

    const { failures, remaining } = await fix(dir, {
      beforeWrite: async (file) => {
        if (file === config) throw new Error('store went away');
        return null;
      },
    });

    expect(fs.readFileSync(config, 'utf-8')).toContain(KEY_A);
    expect(failures).toHaveLength(1);
    expect(failures[0].file).toBe(config);
    expect(failures[0].reason).toContain('store went away');
    expect(remaining.filter((f) => f.id === 'CRED-001').map((f) => f.filePath)).toEqual(['config.json']);
  });

  it('a dry run asks nothing', async () => {
    const { dir, config } = twoFiles();
    let asked = 0;

    await fix(dir, { dryRun: true, beforeWrite: async () => { asked++; return null; } });

    expect(asked).toBe(0);
    expect(fs.readFileSync(config, 'utf-8')).toContain(KEY_A);
  });
});

// The path asked about, and written, is the one the write lands on. A link
// that stays inside the directory is followed to its file; one that leaves the
// directory is not written through, and the link itself is never replaced.
describe('Credential Protection and a config file reached through a link', () => {
  it('a link to a file outside the directory: nothing is written, the link stays, the finding stays', async () => {
    const dir = tempDir('credvault-link-');
    const elsewhere = tempDir('credvault-link-outside-');
    const real = path.join(elsewhere, 'settings.json');
    fs.writeFileSync(real, JSON.stringify({ apiKey: KEY_A }));
    const link = path.join(dir, 'config.json');
    fs.symlinkSync(real, link);
    const asked: string[] = [];

    const { remaining, failures } = await fix(dir, {
      beforeWrite: async (file) => { asked.push(file); return null; },
    });

    expect(fs.lstatSync(link).isSymbolicLink()).toBe(true);
    expect(fs.readFileSync(real, 'utf-8')).toContain(KEY_A);
    expect(asked).toEqual([]);
    expect(failures.map((f) => f.file)).toEqual([link]);
    expect(failures[0].reason).toContain('outside the scanned directory');
    expect(remaining.filter((f) => f.id === 'CRED-001').map((f) => f.filePath)).toEqual(['config.json']);
    expect(fs.existsSync(path.join(dir, '.env.example'))).toBe(false);
  });

  it('with no beforeWrite, a link out of the directory is still not written through', async () => {
    const dir = tempDir('credvault-link-');
    const elsewhere = tempDir('credvault-link-outside-');
    fs.writeFileSync(path.join(elsewhere, 'mcp.json'), JSON.stringify({ key: KEY_B }));
    fs.symlinkSync(elsewhere, path.join(dir, '.vscode'));

    const { remaining, failures } = await fix(dir, {});

    expect(fs.readFileSync(path.join(elsewhere, 'mcp.json'), 'utf-8')).toContain(KEY_B);
    expect(failures.map((f) => f.file)).toEqual([path.join(dir, '.vscode', 'mcp.json')]);
    expect(remaining.filter((f) => f.id === 'CRED-001').map((f) => f.filePath)).toEqual([path.join('.vscode', 'mcp.json')]);
  });

  it('a link to a file inside the directory: the file is asked about and written, and the link stays a link', async () => {
    const dir = tempDir('credvault-link-');
    fs.mkdirSync(path.join(dir, 'shared'));
    const real = path.join(dir, 'shared', 'agent-settings.json');
    fs.writeFileSync(real, JSON.stringify({ apiKey: KEY_A }));
    const link = path.join(dir, 'config.json');
    fs.symlinkSync(path.join('shared', 'agent-settings.json'), link);
    const asked: string[] = [];

    const { remaining } = await fix(dir, {
      beforeWrite: async (file) => { asked.push(file); return null; },
    });

    expect(asked).toContain(real);
    expect(asked).not.toContain(link);
    expect(fs.lstatSync(link).isSymbolicLink()).toBe(true);
    expect(fs.readFileSync(real, 'utf-8')).not.toContain(KEY_A);
    expect(remaining.filter((f) => f.id === 'CRED-001')).toEqual([]);
  });

  it('an .env.example that is a link out of the directory is not written through', async () => {
    const { dir, config } = twoFiles();
    const elsewhere = tempDir('credvault-link-outside-');
    const theirs = path.join(elsewhere, 'their.env.example');
    fs.writeFileSync(theirs, '# theirs\n');
    fs.symlinkSync(theirs, path.join(dir, '.env.example'));

    const { failures } = await fix(dir, {});

    // Precondition: the config file itself was rewritten.
    expect(fs.readFileSync(config, 'utf-8')).not.toContain(KEY_A);
    expect(fs.readFileSync(theirs, 'utf-8')).toBe('# theirs\n');
    expect(failures.map((f) => f.file)).toEqual([path.join(dir, '.env.example')]);
  });
});

describe('a JWT secret finding is fixed only in the file that was written', () => {
  it('one file written in the JWT pass, another refused: the refused file keeps its CRED-004 finding', async () => {
    const dir = tempDir('credvault-jwt-');
    // Two keys of one kind: the first pass replaces one, the JWT pass the other.
    const config = path.join(dir, 'config.json');
    fs.writeFileSync(config, JSON.stringify({ jwt_secret: 'x', a: KEY_A, b: ['sk', '-ant-api03-', 'c'.repeat(30)].join('') }, null, 2));
    fs.mkdirSync(path.join(dir, '.openclaw'));
    const refused = path.join(dir, '.openclaw', 'config.json');
    fs.writeFileSync(refused, JSON.stringify({ jwt_secret: 'y', key: KEY_B }, null, 2));

    const { remaining, remediations } = await fix(dir, {
      beforeWrite: async (file) => (file === refused ? 'no copy could be kept' : null),
    });

    // Precondition: the JWT pass wrote config.json, so a CRED-004 remediation exists.
    expect(remediations.some((r) => r.findingId === 'CRED-004')).toBe(true);
    expect(fs.readFileSync(refused, 'utf-8')).toContain(KEY_B);
    expect(remaining.filter((f) => f.id === 'CRED-004').map((f) => f.filePath))
      .toEqual([path.join('.openclaw', 'config.json')]);
  });
});
