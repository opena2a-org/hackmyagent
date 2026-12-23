/**
 * `rollback` leaves a file alone when it was changed after the fix.
 *
 * `secure --fix` appended its patterns to a `.gitignore` that was already
 * there and kept the earlier copy in the run. A line added to the file after
 * that was gone after `rollback`: the copy went over the file whatever it
 * held, the report read `Rollback complete`, and the exit code was 0. A
 * `.gitignore` the same fix had created, edited the same way, was kept and
 * named, because the run recorded the hash of a file it generated and none
 * for a file it rewrote.
 *
 * Each run now records the sha256 of every file it copied, as the fixes left
 * it (`fixedFileHashes`). `rollback` reads the file before it puts the copy
 * back. A file that holds neither what the fix wrote nor what the copy holds
 * is left as it is and named, the run is kept, and the command exits 1.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFileSync, cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';
import { latestStoreRun, storeRuns } from '../helpers/backup-store';
import { assertDistFreshIfPresent } from '../helpers/dist-freshness';

const CLI = path.join(__dirname, '..', '..', 'dist', 'cli.js');

/** Synthesised at runtime — never a literal in the source tree. */
const FAKE_GH_TOKEN = `ghp_${'c'.repeat(36)}`;

const GITIGNORE_BEFORE = 'node_modules/\n';
const EDIT = 'private-notes.txt\n';
const CONFIG_BEFORE = `${JSON.stringify({ githubToken: FAKE_GH_TOKEN, port: 8080 }, null, 2)}\n`;

const sha256 = (p: string): string => createHash('sha256').update(readFileSync(p)).digest('hex');
const read = (dir: string, rel: string): string => readFileSync(path.join(dir, rel), 'utf-8');

interface Manifest {
  existingFiles: string[];
  createdFiles: Array<{ path: string; sha256: string }>;
  fixedFileHashes?: Record<string, string>;
}

const readManifest = (run: string): Manifest =>
  JSON.parse(readFileSync(path.join(run, '.manifest.json'), 'utf-8')) as Manifest;

/** A project whose `.gitignore` exists before the fix, which then appends to it. */
function projectWithGitignore(prefix: string): string {
  const dir = tempDir(prefix);
  writeFileSync(path.join(dir, 'package.json'), '{"name":"p","version":"1.0.0"}\n');
  writeFileSync(path.join(dir, '.gitignore'), GITIGNORE_BEFORE);
  return dir;
}

/** Run the fix and return the run it wrote, having checked that it rewrote `.gitignore`. */
async function fix(dir: string): Promise<string> {
  await new HardeningScanner().scan({ targetDir: dir, autoFix: true });
  expect(read(dir, '.gitignore'), 'the fix did not change .gitignore; this cell measures nothing')
    .not.toBe(GITIGNORE_BEFORE);
  return latestStoreRun(dir);
}

describe('rollback keeps a file changed after the fix', () => {
  it('records the hash of each copied file as the fixes left it', async () => {
    const dir = projectWithGitignore('hma-edit-hash-');
    writeFileSync(path.join(dir, 'config.json'), CONFIG_BEFORE);

    const manifest = readManifest(await fix(dir));

    expect(read(dir, 'config.json'), 'the fix did not redact the credential').not.toContain(FAKE_GH_TOKEN);
    expect(manifest.existingFiles).toEqual(expect.arrayContaining(['.gitignore', 'config.json']));
    expect(manifest.fixedFileHashes).toEqual({
      '.gitignore': sha256(path.join(dir, '.gitignore')),
      'config.json': sha256(path.join(dir, 'config.json')),
    });
  });

  it('leaves a line added to an existing .gitignore in place, names the file and keeps the run', async () => {
    const dir = projectWithGitignore('hma-edit-existing-');
    const run = await fix(dir);
    const afterFix = read(dir, '.gitignore');
    appendFileSync(path.join(dir, '.gitignore'), EDIT);

    const report = await new HardeningScanner().rollback(dir);

    expect(read(dir, '.gitignore'), 'the line added after the fix is gone').toBe(afterFix + EDIT);
    expect(report.restored).toEqual([]);
    expect(report.unrestored).toEqual([{
      path: '.gitignore',
      reason: 'it was changed after the fix, and restoring it would discard that change',
      backupHoldsCopy: true,
      editedAfterFix: true,
    }]);
    // The copy from before the fix is still where the report says it is.
    expect(report.backupRetainedAt).toBeDefined();
    expect(readFileSync(path.join(report.backupRetainedAt as string, '.gitignore'), 'utf-8')).toBe(GITIGNORE_BEFORE);
    expect(existsSync(run)).toBe(true);
  });

  it('restores an existing .gitignore nobody changed after the fix, and uses the run up', async () => {
    const dir = projectWithGitignore('hma-edit-untouched-');
    const run = await fix(dir);

    const report = await new HardeningScanner().rollback(dir);

    expect(read(dir, '.gitignore')).toBe(GITIGNORE_BEFORE);
    expect(report.restored).toEqual(['.gitignore']);
    expect(report.unrestored).toEqual([]);
    expect(existsSync(run)).toBe(false);
  });

  it('keeps a .gitignore the fix created and the user then edited, as it did before', async () => {
    const dir = tempDir('hma-edit-created-');
    writeFileSync(path.join(dir, 'package.json'), '{"name":"p","version":"1.0.0"}\n');
    await new HardeningScanner().scan({ targetDir: dir, autoFix: true });
    expect(existsSync(path.join(dir, '.gitignore')), 'the fix created no .gitignore; this cell measures nothing').toBe(true);
    const afterFix = read(dir, '.gitignore');
    appendFileSync(path.join(dir, '.gitignore'), EDIT);

    const report = await new HardeningScanner().rollback(dir);

    expect(read(dir, '.gitignore')).toBe(afterFix + EDIT);
    expect(report.keptModified).toEqual(['.gitignore']);
    expect(report.removed).toEqual([]);
  });

  it('restores the files nobody changed and keeps the one that was', async () => {
    const dir = projectWithGitignore('hma-edit-mixed-');
    writeFileSync(path.join(dir, 'config.json'), CONFIG_BEFORE);
    await fix(dir);
    expect(read(dir, 'config.json'), 'the fix did not redact the credential').not.toContain(FAKE_GH_TOKEN);
    const afterFix = read(dir, '.gitignore');
    appendFileSync(path.join(dir, '.gitignore'), EDIT);

    const report = await new HardeningScanner().rollback(dir);

    expect(read(dir, 'config.json')).toBe(CONFIG_BEFORE);
    expect(read(dir, '.gitignore')).toBe(afterFix + EDIT);
    expect(report.restored).toEqual(['config.json']);
    expect(report.unrestored.map((u) => [u.path, u.editedAfterFix])).toEqual([['.gitignore', true]]);
    expect(report.backupRetainedAt).toBeDefined();
  });

  it('finishes on the next run once the file holds the copy from before the fix', async () => {
    const dir = projectWithGitignore('hma-edit-by-hand-');
    const run = await fix(dir);
    appendFileSync(path.join(dir, '.gitignore'), EDIT);
    const first = await new HardeningScanner().rollback(dir);
    expect(first.unrestored.map((u) => u.path)).toEqual(['.gitignore']);

    // What the report asks for: the user settles the file by hand. Here they
    // take the copy from before the fix as it is.
    writeFileSync(path.join(dir, '.gitignore'), readFileSync(path.join(run, '.gitignore')));
    const second = await new HardeningScanner().rollback(dir);

    expect(second.unrestored).toEqual([]);
    expect(second.restored).toEqual(['.gitignore']);
    expect(read(dir, '.gitignore')).toBe(GITIGNORE_BEFORE);
    expect(existsSync(run)).toBe(false);
  });

  it('does not reach past the run for an older one that would put its own copy over the change', async () => {
    const dir = projectWithGitignore('hma-edit-older-');
    const run = await fix(dir);
    const afterFix = read(dir, '.gitignore');
    // An older run of the same store, as an earlier build wrote it: a copy
    // and no hash. Its name sorts before every run written today.
    const older = path.join(path.dirname(run), '2020-01-01-000000000-000-00000000');
    cpSync(run, older, { recursive: true });
    writeFileSync(path.join(older, '.gitignore'), 'older-copy\n');
    writeFileSync(path.join(older, '.manifest.json'), JSON.stringify({
      version: 2, existingFiles: ['.gitignore'], absentAtBackup: [], createdFiles: [],
    }));
    expect(await storeRuns(dir)).toEqual([path.basename(older), path.basename(run)]);
    appendFileSync(path.join(dir, '.gitignore'), EDIT);

    const report = await new HardeningScanner().rollback(dir);

    expect(read(dir, '.gitignore')).toBe(afterFix + EDIT);
    expect(report.backupUsed).toBe(path.basename(run));
    expect(report.barrenBackups).toEqual([]);
    expect(report.unrestored.map((u) => u.path)).toEqual(['.gitignore']);

    // The older run is one `rollback` does use when it is the newest: with the
    // first run deleted, as the report asks, its copy goes back. So the cell
    // above was not passing because the older run could not be read.
    rmSync(run, { recursive: true, force: true });
    const next = await new HardeningScanner().rollback(dir);
    expect(next.restored).toEqual(['.gitignore']);
    expect(read(dir, '.gitignore')).toBe('older-copy\n');
  });

  it('does not take a hash from a backup directory inside the project', async () => {
    // No release wrote `fixedFileHashes` inside the tree, so one found there
    // was written by the tree. Such a run restores as it always has.
    const dir = tempDir('hma-edit-in-tree-');
    writeFileSync(path.join(dir, '.gitignore'), 'current\n');
    const inTree = path.join(dir, '.hackmyagent-backup', '2026-07-27-120000');
    mkdirSync(inTree, { recursive: true });
    writeFileSync(path.join(inTree, '.gitignore'), GITIGNORE_BEFORE);
    writeFileSync(path.join(inTree, '.manifest.json'), JSON.stringify({
      version: 2,
      existingFiles: ['.gitignore'],
      fixedFileHashes: { '.gitignore': 'f'.repeat(64) },
      absentAtBackup: [],
      createdFiles: [],
    }));

    const report = await new HardeningScanner().rollback(dir);

    expect(report.backupSource).toBe('in-tree');
    expect(report.restored).toEqual(['.gitignore']);
    expect(read(dir, '.gitignore')).toBe(GITIGNORE_BEFORE);
  });
});

describe('the rollback command on a file changed after the fix', () => {
  // This suite spawns the built CLI, so a build older than `src/` fails here.
  beforeAll(assertDistFreshIfPresent);

  const run = (args: string[], home: string) => spawnSync('node', [CLI, ...args], {
    encoding: 'utf-8',
    timeout: 180_000,
    env: { ...process.env, HOME: home, NO_COLOR: '1' },
  });

  it('exits 1, says the rollback is incomplete, and keeps the edits to .gitignore and SOUL.md', () => {
    const dir = projectWithGitignore('hma-edit-cli-');
    const home = tempDir('hma-edit-cli-home-');
    const soulBefore = '# Soul\n\nBe kind.\n';
    writeFileSync(path.join(dir, 'SOUL.md'), soulBefore);

    const fixRun = run(['secure', dir, '--fix', '--ci'], home);
    expect(fixRun.error).toBeUndefined();
    const gitignoreAfterFix = read(dir, '.gitignore');
    const soulAfterFix = read(dir, 'SOUL.md');
    expect(gitignoreAfterFix, 'the fix did not change .gitignore').not.toBe(GITIGNORE_BEFORE);
    // The governance fix rewrites SOUL.md after the scan has recorded its
    // hashes, so the hash the run holds for it has to be the later one.
    expect(soulAfterFix, 'the governance fix did not rewrite SOUL.md').not.toBe(soulBefore);

    appendFileSync(path.join(dir, '.gitignore'), EDIT);
    const rollback = run(['rollback', dir], home);
    const stdout = rollback.stdout || '';

    expect(read(dir, '.gitignore')).toBe(gitignoreAfterFix + EDIT);
    // SOUL.md was not changed after the fix, so it goes back.
    expect(read(dir, 'SOUL.md')).toBe(soulBefore);
    expect(rollback.status).toBe(1);
    expect(stdout).toContain('[!] Rollback incomplete');
    expect(stdout).not.toContain('Rollback complete');
    expect(stdout).toContain('Did not restore 1 file (the backup was kept: it still holds a copy of it):');
    expect(stdout).toMatch(/not restored\s+\.gitignore\s+— it was changed after the fix, and restoring it would discard that change/);
    expect(stdout).toContain('backup kept at');
    expect(stdout).toContain('It holds changes made after the fix. Compare it with its copy in the backup, keep what you want from both, then delete the backup directory.');
    expect(stdout, 'the step that would discard the change is offered').not.toContain('Copy those files back by hand');
  });

  it('exits 0 and restores both files when neither was changed after the fix', () => {
    const dir = projectWithGitignore('hma-edit-cli-clean-');
    const home = tempDir('hma-edit-cli-clean-home-');
    const soulBefore = '# Soul\n\nBe kind.\n';
    writeFileSync(path.join(dir, 'SOUL.md'), soulBefore);

    expect(run(['secure', dir, '--fix', '--ci'], home).error).toBeUndefined();
    expect(read(dir, 'SOUL.md'), 'the governance fix did not rewrite SOUL.md').not.toBe(soulBefore);

    const rollback = run(['rollback', dir], home);

    expect(rollback.status).toBe(0);
    expect(rollback.stdout || '').toContain('[+] Rollback complete');
    expect(read(dir, '.gitignore')).toBe(GITIGNORE_BEFORE);
    expect(read(dir, 'SOUL.md')).toBe(soulBefore);
  });
});
