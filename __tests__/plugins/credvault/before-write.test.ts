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
