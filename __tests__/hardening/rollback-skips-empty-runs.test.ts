/**
 * A `--fix` run that changed nothing is not a step to undo.
 *
 * Measured before this change: `secure --fix` twice on a project with one
 * fixable file left two runs in the backup store, the second listing nothing.
 * The first `rollback` used that empty run, exited 0 with no file restored and
 * advised running it again; only the second `rollback` restored the file.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { storeDirOf, storeRuns } from '../helpers/backup-store';
import { tempDir } from '../helpers/temp-dir';

const TEST_TIMEOUT = 300_000;

/** Synthesised at runtime, never a literal in the source tree. */
const FAKE_GH_TOKEN = `ghp_${'c'.repeat(36)}`;
const original = `${JSON.stringify({ githubToken: FAKE_GH_TOKEN, port: 8080 }, null, 2)}\n`;

function project(): { dir: string; config: string } {
  const dir = tempDir('hma-empty-run-');
  const config = path.join(dir, 'config.json');
  writeFileSync(path.join(dir, 'package.json'), '{"name":"p","version":"1.0.0"}\n');
  writeFileSync(config, original);
  chmodSync(config, 0o644);
  return { dir, config };
}

const fix = (dir: string) => new HardeningScanner().scan({ targetDir: dir, autoFix: true });
const rollback = (dir: string) => new HardeningScanner().rollback(dir);

/** The files the run lists as changed, by any kind of record. */
async function listedBy(dir: string, run: string): Promise<string[]> {
  const m = JSON.parse(readFileSync(path.join(await storeDirOf(dir), run, '.manifest.json'), 'utf-8'));
  return [...m.existingFiles, ...m.createdFiles, ...Object.keys(m.modeOnlyFiles ?? {})];
}

/** A run that changed config.json, then `empties` runs that changed nothing. Oldest first. */
async function fixThenEmpties(dir: string, config: string, empties: number): Promise<string[]> {
  await fix(dir);
  expect(readFileSync(config, 'utf-8'), 'the fix changed nothing; this test measures nothing').not.toBe(original);
  for (let i = 0; i < empties; i++) await fix(dir);
  const runs = await storeRuns(dir);
  expect(runs).toHaveLength(1 + empties);
  for (const run of runs.slice(1)) {
    expect(await listedBy(dir, run), 'a later run changed a file; this test measures nothing').toEqual([]);
  }
  return runs;
}

describe('rollback passes over --fix runs that changed nothing', () => {
  it('one rollback restores the file, past every empty run in front of it', async () => {
    const { dir, config } = project();
    const [changed, ...empties] = await fixThenEmpties(dir, config, 2);

    const report = await rollback(dir);

    expect(report.restored).toEqual(['config.json']);
    expect(readFileSync(config, 'utf-8')).toBe(original);
    expect(report.backupUsed).toBe(changed);
    expect(report.emptyRunsRemoved).toEqual([...empties].reverse());
    expect(report.barrenBackups).toEqual([]);
    expect(report.backupsBehind).toBe(0);
    expect(await storeRuns(dir)).toEqual([]);
  }, TEST_TIMEOUT);

  it('undoes one run that changed a file, not the one before it as well', async () => {
    const { dir, config } = project();
    await fix(dir);
    const afterFirst = readFileSync(config, 'utf-8');
    const edited = original.replace('8080', '9090');
    writeFileSync(config, edited);
    await fix(dir);
    expect(readFileSync(config, 'utf-8'), 'the second fix changed nothing; this test measures nothing').not.toBe(edited);
    await fix(dir);
    expect(afterFirst).not.toBe(original);
    const runs = await storeRuns(dir);
    expect(runs).toHaveLength(3);

    const report = await rollback(dir);

    expect(report.backupUsed).toBe(runs[1]);
    expect(readFileSync(config, 'utf-8')).toBe(edited);
    expect(report.backupsBehind).toBe(1);
    expect(await storeRuns(dir)).toEqual([runs[0]]);
  }, TEST_TIMEOUT);

  it('reports no file restored when every run is empty, and removes them all', async () => {
    const { dir, config } = project();
    writeFileSync(config, '{"port":8080}\n');
    await fix(dir);
    await fix(dir);
    const runs = await storeRuns(dir);
    // The first run can create a file (a .gitignore); this test needs none that did.
    for (const run of runs) {
      const manifest = path.join(await storeDirOf(dir), run, '.manifest.json');
      writeFileSync(manifest, JSON.stringify({ version: 2, existingFiles: [], absentAtBackup: [], createdFiles: [] }));
    }

    const report = await rollback(dir);

    expect(report.restored).toEqual([]);
    expect(report.removed).toEqual([]);
    expect(report.backupUsed).toBe(runs[1]);
    expect(report.emptyRunsRemoved).toEqual([runs[0]]);
    expect(report.backupsBehind).toBe(0);
    expect(await storeRuns(dir)).toEqual([]);
  }, TEST_TIMEOUT);

  it('keeps and names a run that lists nothing but holds a file', async () => {
    const { dir, config } = project();
    const [, empty] = await fixThenEmpties(dir, config, 1);
    const stray = path.join(await storeDirOf(dir), empty, 'kept.json');
    writeFileSync(stray, '{}\n');

    const report = await rollback(dir);

    expect(report.restored).toEqual(['config.json']);
    expect(report.emptyRunsRemoved).toEqual([]);
    expect(report.barrenBackups).toEqual([{ name: empty, listed: 0 }]);
    expect(existsSync(stray)).toBe(true);
  }, TEST_TIMEOUT);

  it('does not report success past an empty run when the run behind it cannot be used', async () => {
    const { dir, config } = project();
    const [changed] = await fixThenEmpties(dir, config, 1);
    const manifest = path.join(await storeDirOf(dir), changed, '.manifest.json');
    writeFileSync(manifest, 'not json');

    await expect(rollback(dir)).rejects.toThrow(changed);
    expect(existsSync(path.join(await storeDirOf(dir), changed, 'config.json')), 'the only copy was removed').toBe(true);
  }, TEST_TIMEOUT);
});

describe('the CLI, fix twice and roll back once', () => {
  beforeAll(assertDistFresh);

  function hma(args: string[]): { status: number | null; out: string } {
    const env: NodeJS.ProcessEnv = { ...process.env, NO_COLOR: '1' };
    delete env.ANTHROPIC_API_KEY;
    const r = spawnSync(process.execPath, [BUILT_CLI, ...args], {
      encoding: 'utf8', env, timeout: 240_000, maxBuffer: 64 * 1024 * 1024,
    });
    return { status: r.status, out: `${r.stdout ?? ''}${r.stderr ?? ''}` };
  }

  it('restores the original on the first rollback and advises no second one', async () => {
    const { dir, config } = project();
    hma(['secure', '--fix', dir]);
    const fixed = readFileSync(config, 'utf-8');
    expect(fixed, 'the fix changed nothing; this test measures nothing').not.toBe(original);
    hma(['secure', '--fix', dir]);
    expect(readFileSync(config, 'utf-8')).toBe(fixed);
    const runs = await storeRuns(dir);
    expect(runs).toHaveLength(2);
    expect(await listedBy(dir, runs[1]), 'the second run changed a file; this test measures nothing').toEqual([]);

    const back = hma(['rollback', dir]);

    expect(back.status, back.out).toBe(0);
    expect(readFileSync(config, 'utf-8')).toBe(original);
    expect(back.out).toContain('Restored 1 modified file,');
    expect(back.out).toContain('Also removed 1 backup of a --fix run that changed nothing.');
    expect(back.out).not.toMatch(/again to undo/);
    expect(await storeRuns(dir)).toEqual([]);
  }, TEST_TIMEOUT);
});
