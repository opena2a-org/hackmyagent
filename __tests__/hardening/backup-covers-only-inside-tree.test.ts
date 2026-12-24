// The gate in front of a fix write answers the question `rollback` asks before
// it restores: does this path resolve to a place inside the directory? A path
// that does not is not covered, so no caller can write a file whose copy
// `rollback` would then refuse to put back.

import { describe, it, expect } from 'vitest';
import { mkdirSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';

async function begun(): Promise<{ dir: string; scanner: HardeningScanner; elsewhere: string }> {
  const dir = tempDir('hma-backup-inside-tree-');
  const elsewhere = tempDir('hma-backup-inside-tree-outside-');
  const scanner = new HardeningScanner();
  // Precondition for every case below: the backup itself could be started.
  expect(await scanner.beginExternalBackup(dir)).not.toBeNull();
  return { dir, scanner, elsewhere };
}

describe('the backup covers a write only where rollback could restore it', () => {
  it('covers a regular file inside the directory', async () => {
    const { dir, scanner } = await begun();
    writeFileSync(path.join(dir, 'settings.json'), '{}\n');
    expect(await scanner.ensureExternalBackupCovers(path.join(dir, 'settings.json'))).toBe(true);
  });

  it('refuses a file under a directory that is a link out of the directory', async () => {
    const { dir, scanner, elsewhere } = await begun();
    writeFileSync(path.join(elsewhere, 'mcp.json'), '{}\n');
    symlinkSync(elsewhere, path.join(dir, '.vscode'));
    expect(await scanner.ensureExternalBackupCovers(path.join(dir, '.vscode', 'mcp.json'))).toBe(false);
  });

  it('refuses a file that does not exist yet under a directory that is a link out of the directory', async () => {
    const { dir, scanner, elsewhere } = await begun();
    symlinkSync(elsewhere, path.join(dir, '.claude'));
    expect(await scanner.ensureExternalBackupCovers(path.join(dir, '.claude', 'settings.json'))).toBe(false);
  });

  it('refuses a file that is a link out of the directory', async () => {
    const { dir, scanner, elsewhere } = await begun();
    writeFileSync(path.join(elsewhere, 'their.env.example'), '# theirs\n');
    symlinkSync(path.join(elsewhere, 'their.env.example'), path.join(dir, 'notes.example'));
    expect(await scanner.ensureExternalBackupCovers(path.join(dir, 'notes.example'))).toBe(false);
  });

  it('covers a file that is a link to a file inside the directory', async () => {
    const { dir, scanner } = await begun();
    mkdirSync(path.join(dir, 'shared'));
    writeFileSync(path.join(dir, 'shared', 'settings.json'), '{}\n');
    symlinkSync(path.join('shared', 'settings.json'), path.join(dir, 'linked-settings.json'));
    expect(await scanner.ensureExternalBackupCovers(path.join(dir, 'linked-settings.json'))).toBe(true);
  });
});
