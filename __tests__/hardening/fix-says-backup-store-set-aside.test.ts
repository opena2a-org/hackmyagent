/**
 * #1035 — `--fix` says when it sets a backup store aside.
 *
 * A store under the target's key whose `target.json` HackMyAgent did not
 * write, or names a directory created at another time, is never used and
 * never deleted: the next `--fix` renames it to
 * `<key>.replaced-<time>-<random>` and starts a new one. Measured before this
 * change, the run printed nothing about the rename. The renamed store can hold
 * another directory's pre-fix copies, credentials among them.
 *
 * Now `prepareArchiveStore` returns the path it moved the store to, and every
 * text channel that names the run's backup prints one line with that path and
 * the command that lists it. The `Backups:` line and the `--json` documents
 * are what they were.
 *
 * Each cell runs against a backup store root of its own, so the store it
 * spoils is the one it made and no store an earlier cell left is in the root.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { prepareArchiveStore } from '../../src/store/archive-store';
import { assertDistFresh } from '../helpers/dist-freshness';
import { storeDirOf, storeRuns } from '../helpers/backup-store';
import { tempDir } from '../helpers/temp-dir';

const CLI = path.resolve(__dirname, '..', '..', 'dist', 'cli.js');

/** Assembled at run time, so no credential-shaped literal is in the source tree. */
const FAKE_GH_TOKEN = ['gh', 'p_', 'a'.repeat(36)].join('');

const SPOILED_RECORD = 'not a record HackMyAgent wrote\n';
const RUN = '2026-11-25-000000000-000-abcdef01';

let savedRoot: string | undefined;
beforeEach(() => {
  savedRoot = process.env.HMA_BACKUP_HOME;
  process.env.HMA_BACKUP_HOME = realpathSync.native(tempDir('hma-1035-root-'));
});
afterEach(() => {
  if (savedRoot === undefined) delete process.env.HMA_BACKUP_HOME;
  else process.env.HMA_BACKUP_HOME = savedRoot;
});

/** A tree `--fix` changes: the token in `config.json` is replaced by a reference. */
function fixableTree(): string {
  const dir = realpathSync.native(tempDir('hma-1035-proj-'));
  writeFileSync(path.join(dir, 'package.json'), '{"name":"p","version":"1.0.0"}\n');
  writeFileSync(path.join(dir, 'config.json'), `${JSON.stringify({ githubToken: FAKE_GH_TOKEN, port: 8080 }, null, 2)}\n`);
  return dir;
}

/**
 * `target`'s store, holding one run and a `target.json` HackMyAgent did not
 * write: the store the next `--fix` sets aside. Returns the store's path.
 */
async function spoiledStore(target: string): Promise<string> {
  const { dir } = await prepareArchiveStore(target);
  mkdirSync(path.join(dir, RUN), { mode: 0o700 });
  writeFileSync(path.join(dir, RUN, 'kept.txt'), 'a copy an earlier run took\n');
  writeFileSync(path.join(dir, 'target.json'), SPOILED_RECORD);
  return dir;
}

/** The stores set aside from `store`, as absolute paths. */
function setAsideFrom(store: string): string[] {
  return readdirSync(path.dirname(store))
    .filter((n) => n.startsWith(`${path.basename(store)}.replaced-`))
    .map((n) => path.join(path.dirname(store), n))
    .sort();
}

/** The one line, for a store moved to `aside`. */
const setAsideLine = (aside: string): string =>
  'Backup store set aside: the store found under this directory\'s device, inode number and creation time was not '
  + `recorded for this directory, so --fix moved it to ${aside}, deleted nothing in it, and started a new one. `
  + '`hackmyagent backups` lists it.';

const setAsideLines = (out: string): string[] => out.split('\n').filter((l) => l.includes('Backup store set aside'));

describe('#1035 prepareArchiveStore returns the path it moved a store to', () => {
  it('returns no setAside for a new store or one it recorded, and the moved path for a store it set aside', async () => {
    const target = fixableTree();

    const first = await prepareArchiveStore(target);
    expect(first, 'a new store was reported as set aside').toEqual({ dir: realpathSync.native(await storeDirOf(target)) });
    expect(await prepareArchiveStore(target)).toEqual({ dir: first.dir });

    const store = await spoiledStore(target);
    expect(store).toBe(first.dir);
    const moved = await prepareArchiveStore(target);

    expect(moved.dir, 'the target\'s store is at another path').toBe(first.dir);
    expect(moved.setAside, 'a store that was moved aside was not reported').toBeDefined();
    expect(setAsideFrom(first.dir)).toEqual([moved.setAside]);
    // The store set aside is the one that was there, whole.
    expect(readFileSync(path.join(moved.setAside!, 'target.json'), 'utf-8')).toBe(SPOILED_RECORD);
    expect(readFileSync(path.join(moved.setAside!, RUN, 'kept.txt'), 'utf-8')).toBe('a copy an earlier run took\n');
    expect(await storeRuns(target), 'the new store holds the run of the one set aside').toEqual([]);

    expect(await prepareArchiveStore(target), 'a store the last call recorded was set aside again').toEqual({ dir: first.dir });
    expect(setAsideFrom(first.dir)).toEqual([moved.setAside]);
  });
});

describe('#1035 a --fix run that set a store aside prints one line naming it', () => {
  beforeAll(assertDistFresh);

  interface Spawned { stdout: string; stderr: string; status: number | null }

  /** The built CLI, with this cell's store root and a home directory of its own. */
  function hma(args: string[], nodeArgs: string[] = []): Spawned {
    const home = tempDir('hma-1035-home-');
    const env: NodeJS.ProcessEnv = { ...process.env, NO_COLOR: '1', HOME: home, OPENA2A_HOME: home };
    delete env.HMA_CLI_PREFIX;
    const res = spawnSync(process.execPath, [...nodeArgs, CLI, ...args], { encoding: 'utf8', timeout: 120_000, cwd: home, env });
    // eslint-disable-next-line no-control-regex
    const strip = (s: string | null): string => (s ?? '').replace(/\x1b\[[0-9;]*m/g, '');
    return { stdout: strip(res.stdout), stderr: strip(res.stderr), status: res.status };
  }

  /** The store the run set aside; a run that set none aside measures nothing. */
  function onlySetAside(store: string): string {
    const aside = setAsideFrom(store);
    expect(aside, 'the run did not set the store aside; this cell measures nothing').toHaveLength(1);
    return aside[0];
  }

  const FIX_ARGS = ['--fix', '--static-only', '--no-machine-posture'];

  it('secure --fix: prints the line once, beside Backup created, and the Backups line counts the new store only', async () => {
    const target = fixableTree();

    const first = hma(['secure', target, ...FIX_ARGS]);
    expect(first.stdout, 'the run took no backup; this cell measures nothing').toContain('Backup created:');
    expect(setAsideLines(first.stdout + first.stderr), 'a run that moved nothing said it did').toEqual([]);

    const store = await storeDirOf(target);
    writeFileSync(path.join(store, 'target.json'), SPOILED_RECORD);
    const second = hma(['secure', target, ...FIX_ARGS]);
    const aside = onlySetAside(store);

    expect(setAsideLines(second.stdout)).toEqual([setAsideLine(aside)]);
    expect(setAsideLines(second.stderr)).toEqual([]);
    expect(second.stdout).toContain('Backup created:');
    // The store set aside holds the first run; the new store holds the second.
    expect(second.stdout.split('\n').filter((l) => l.startsWith('Backups: '))).toEqual([
      expect.stringMatching(/^Backups: 1 --fix backup of this directory is kept outside it at /),
    ]);

    const third = hma(['secure', target, ...FIX_ARGS]);
    expect(setAsideLines(third.stdout + third.stderr), 'a later run repeated the line for a store it did not move').toEqual([]);
    expect(setAsideFrom(store)).toEqual([aside]);
  }, 300_000);

  it.each([
    { channel: 'secure --fix --json', args: (t: string) => ['secure', t, ...FIX_ARGS, '--json'] },
    { channel: 'secure -b oasb-1 --fix --format json', args: (t: string) => ['secure', t, '-b', 'oasb-1', '--fix', '--format', 'json'] },
    { channel: 'secure-openclaw --fix --json', args: (t: string) => ['secure-openclaw', '--fix', '--json', t] },
  ])('$channel: the document and stderr carry nothing about the store set aside', async ({ args }) => {
    const target = fixableTree();
    const store = await spoiledStore(target);

    const run = hma(args(target));
    const aside = onlySetAside(store);

    const keys: string[] = [];
    const walk = (v: unknown): void => {
      if (Array.isArray(v)) v.forEach(walk);
      else if (v && typeof v === 'object') {
        for (const [k, inner] of Object.entries(v)) {
          keys.push(k);
          walk(inner);
        }
      }
    };
    walk(JSON.parse(run.stdout));
    expect(keys.filter((k) => /aside|replaced/i.test(k)), 'the document gained a field').toEqual([]);
    expect(run.stdout).not.toContain(path.basename(aside));
    expect(setAsideLines(run.stdout + run.stderr)).toEqual([]);
  }, 300_000);

  it.each(['oasb-1', 'oasb-2'])('secure -b %s --fix, text report: prints the line on stdout', async (benchmark) => {
    const target = fixableTree();
    const store = await spoiledStore(target);

    const run = hma(['secure', target, '-b', benchmark, '--fix']);

    expect(setAsideLines(run.stdout)).toEqual([setAsideLine(onlySetAside(store))]);
    expect(setAsideLines(run.stderr)).toEqual([]);
  }, 300_000);

  it.each(['sarif', 'html', 'asp'])('secure -b oasb-1 --fix --format %s: prints the line on stderr, outside the document', async (format) => {
    const target = fixableTree();
    const store = await spoiledStore(target);

    const run = hma(['secure', target, '-b', 'oasb-1', '--fix', '--format', format]);

    expect(setAsideLines(run.stderr)).toEqual([setAsideLine(onlySetAside(store))]);
    expect(setAsideLines(run.stdout)).toEqual([]);
  }, 300_000);

  it('secure-openclaw --fix: prints the line on stdout', async () => {
    const target = fixableTree();
    const store = await spoiledStore(target);

    const run = hma(['secure-openclaw', '--fix', target]);

    expect(setAsideLines(run.stdout)).toEqual([setAsideLine(onlySetAside(store))]);
    expect(setAsideLines(run.stderr)).toEqual([]);
  }, 300_000);

  /**
   * Node arguments that make the run's backup fail after its store was
   * prepared: writing the backup's manifest under the store root ends as a
   * full disk would end it. The store is moved aside before that write, so the
   * run has moved a store and taken no backup.
   */
  function backupFailsAtItsManifest(): string[] {
    const preload = path.join(tempDir('hma-1035-preload-'), 'manifest-write-fails.cjs');
    writeFileSync(preload, [
      'const fs = require(\'node:fs\');',
      'const path = require(\'node:path\');',
      'const root = process.env.HMA_BACKUP_HOME;',
      'const writeFile = fs.promises.writeFile;',
      'fs.promises.writeFile = async function (p, ...rest) {',
      '  if (typeof p === \'string\' && path.basename(p) === \'.manifest.json\' && p.startsWith(root + path.sep)) {',
      '    throw Object.assign(new Error(\'ENOSPC: no space left on device, write\'), { code: \'ENOSPC\', path: p });',
      '  }',
      '  return writeFile.call(this, p, ...rest);',
      '};',
      '',
    ].join('\n'));
    return ['--require', preload];
  }

  const SKILL_LINE = 'filesystem: * and more';

  /** A tree with a skill file, so `secure-openclaw` has a check to evaluate and a fix to apply. */
  function skillTree(): string {
    const dir = realpathSync.native(tempDir('hma-1035-skill-'));
    mkdirSync(path.join(dir, 'skills', 'demo'), { recursive: true });
    writeFileSync(path.join(dir, 'skills', 'demo', 'SKILL.md'), `---\nname: demo\ndescription: demo skill\n---\n# Demo\n\n${SKILL_LINE}\n`);
    return dir;
  }

  // The store is moved before the run's backup directory is made, so a run
  // whose backup then failed has moved it too. Each report names the store
  // it moved, with no "Backup created:" beside the line.
  it.each([
    {
      channel: 'secure-openclaw --fix, the report with a risk level',
      tree: skillTree,
      args: (t: string) => ['secure-openclaw', '--fix', t],
      reached: (run: Spawned) => expect(run.stdout, 'the run printed no risk level; this cell measures nothing').toMatch(/^Risk Level: /m),
    },
    {
      channel: 'secure-openclaw --fix, the report with no OpenClaw check to evaluate',
      tree: fixableTree,
      args: (t: string) => ['secure-openclaw', '--fix', t],
      reached: (run: Spawned) => expect(run.stderr, 'the run was measured; this cell measures nothing').toContain('NOT MEASURED'),
    },
    {
      channel: 'secure --fix',
      tree: fixableTree,
      args: (t: string) => ['secure', t, ...FIX_ARGS],
      reached: (run: Spawned) => expect(run.stdout, 'the run did not report the failed backup; this cell measures nothing').toContain('FIX-BACKUP-FAILED'),
    },
  ])('$channel, when the backup failed after the store was moved: prints the line on stdout', async ({ tree, args, reached }) => {
    const target = tree();
    const store = await spoiledStore(target);

    const run = hma(args(target), backupFailsAtItsManifest());
    const aside = onlySetAside(store);

    reached(run);
    expect(run.stdout, 'the run took a backup; this cell measures nothing').not.toContain('Backup created:');
    expect(setAsideLines(run.stdout)).toEqual([setAsideLine(aside)]);
    expect(setAsideLines(run.stderr)).toEqual([]);
  }, 300_000);

  it('secure-openclaw --fix, the report with a risk level: a run whose backup failed and that moved no store prints no line', () => {
    const target = skillTree();

    const run = hma(['secure-openclaw', '--fix', target], backupFailsAtItsManifest());

    expect(run.stdout).toMatch(/^Risk Level: /m);
    expect(run.stdout).not.toContain('Backup created:');
    expect(readFileSync(path.join(target, 'skills', 'demo', 'SKILL.md'), 'utf-8').split('\n')[6], 'a fix was written with no backup').toBe(SKILL_LINE);
    expect(setAsideLines(run.stdout + run.stderr)).toEqual([]);
  }, 300_000);
});
