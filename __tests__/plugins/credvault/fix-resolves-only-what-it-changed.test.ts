// A CRED-001 finding counts as fixed only where the fix changed the file and
// the credential is gone from that line. Before, one CRED-001 remediation
// cleared every CRED-001 finding as soon as any file was written.

import { describe, it, expect, afterEach } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { CredVaultPlugin } from '../../../src/plugins/credvault';
import { findingResolved } from '../../../src/plugins/core';
import { tempDir } from '../../helpers/temp-dir';

const KEY_A = ['sk', '-ant-api03-', 'a'.repeat(30)].join('');
const KEY_B = ['sk', '-ant-api03-', 'b'.repeat(30)].join('');

const locked: string[] = [];
afterEach(() => {
  for (const d of locked.splice(0)) fs.chmodSync(d, 0o755);
});

async function fixAndRemaining(dir: string) {
  const plugin = new CredVaultPlugin();
  await plugin.init();
  const findings = await plugin.scan(dir);
  const failures: Array<{ file: string; reason: string }> = [];
  const remediations = await plugin.fix(dir, {
    onWriteFailed: (file, reason) => failures.push({ file, reason }),
  });
  const remaining = findings.filter((f) => !findingResolved(f, remediations));
  return { findings, remediations, remaining, failures };
}

describe('Credential Protection fix resolves only what it changed', () => {
  it('a file whose write is refused keeps its finding, and the refusal is reported with its reason', async () => {
    const dir = tempDir('credvault-refused-');
    fs.writeFileSync(path.join(dir, 'config.json'), JSON.stringify({ apiKey: KEY_A }));
    fs.mkdirSync(path.join(dir, '.vscode'));
    fs.writeFileSync(path.join(dir, '.vscode', 'mcp.json'), JSON.stringify({ key: KEY_B }));
    fs.chmodSync(path.join(dir, '.vscode'), 0o555);
    locked.push(path.join(dir, '.vscode'));

    const { findings, remaining, failures } = await fixAndRemaining(dir);

    expect(findings.filter((f) => f.id === 'CRED-001').map((f) => f.filePath).sort())
      .toEqual(['.vscode/mcp.json', 'config.json']);
    expect(remaining.map((f) => `${f.id} ${f.filePath}`)).toEqual(['CRED-001 .vscode/mcp.json']);
    expect(failures).toHaveLength(1);
    expect(failures[0].file).toBe(path.join(dir, '.vscode', 'mcp.json'));
    expect(failures[0].reason).toMatch(/EACCES|EPERM/);
    // No temporary file is left beside the refused one.
    fs.chmodSync(path.join(dir, '.vscode'), 0o755);
    expect(fs.readdirSync(path.join(dir, '.vscode'))).toEqual(['mcp.json']);
  });

  it('a .env line the replacement does not reach keeps its finding when another line is fixed', async () => {
    const dir = tempDir('credvault-unchanged-line-');
    fs.writeFileSync(
      path.join(dir, '.env'),
      [`ANTHROPIC_API_KEY=${KEY_A}`, 'DB_PASSWORD=hunter2-not-a-shape', ''].join('\n'),
    );

    const { findings, remaining } = await fixAndRemaining(dir);

    expect(findings.filter((f) => f.id === 'CRED-001')).toHaveLength(2);
    expect(fs.readFileSync(path.join(dir, '.env'), 'utf-8')).toContain('DB_PASSWORD=hunter2-not-a-shape');
    expect(remaining.map((f) => `${f.id} ${f.filePath}:${f.line} ${f.severity}`))
      .toEqual(['CRED-001 .env:2 high']);
  });

  it('writes no .env.example and reports nothing fixed when every write is refused', async () => {
    const dir = tempDir('credvault-all-refused-');
    fs.mkdirSync(path.join(dir, '.vscode'));
    fs.writeFileSync(path.join(dir, '.vscode', 'mcp.json'), JSON.stringify({ key: KEY_B }));
    fs.chmodSync(path.join(dir, '.vscode'), 0o555);
    locked.push(path.join(dir, '.vscode'));

    const { remediations, remaining } = await fixAndRemaining(dir);

    expect(remediations).toEqual([]);
    expect(remaining.map((f) => f.filePath)).toEqual(['.vscode/mcp.json']);
    expect(fs.existsSync(path.join(dir, '.env.example'))).toBe(false);
  });
});
