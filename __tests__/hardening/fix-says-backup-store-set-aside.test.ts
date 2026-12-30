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
 * command that starts a backup (`secure --fix`, `secure-openclaw --fix`,
 * `fix-all`, `harden-soul`) prints one line with that path and the command
 * that lists it: on stdout in a text report, and on stderr beside a report
 * whose format is a document with no field for it (`sarif`, `html`, `asff`,
 * `asp`) or ahead of the error a run ended with. The `Backups:` line and the
 * `--json` runs are what they were.
 *
 * The store is moved before the new one is made and recorded, so a run that
 * moved it and then could not make the new store's directory, or write its
 * record, has moved it too. The error `prepareArchiveStore` throws then gives
 * the moved path to `archiveStoreSetAsideOf`, and the run prints the line.
 *
 * Each cell runs against a backup store root of its own, so the store it
 * spoils is the one it made and no store an earlier cell left is in the root.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { archiveStoreSetAsideOf, prepareArchiveStore } from '../../src/store/archive-store';
import { assertDistFresh } from '../helpers/dist-freshness';
import { storeDirOf, storeRuns } from '../helpers/backup-store';
import { tempDir } from '../helpers/temp-dir';

/**
 * The step of making a new store that ends as a full disk would end it:
 * creating the store's directory once the store before it was moved aside, or
 * writing its `target.json`. Both come after the move.
 */
type NewStoreStep = 'store-directory' | 'store-record';
const NEW_STORE_STEPS: NewStoreStep[] = ['store-directory', 'store-record'];

/** The step that fails while a cell calls `prepareArchiveStore` in this process; none when undefined. */
const failing = vi.hoisted(() => ({ step: undefined as 'store-directory' | 'store-record' | undefined }));

vi.mock('fs/promises', async (importOriginal) => {
  const actual = await importOriginal<typeof import('fs/promises')>();
  const nodeFs = await import('node:fs');
  const nodePath = await import('node:path');
  const noSpace = (call: string, p: string): Error =>
    Object.assign(new Error(`ENOSPC: no space left on device, ${call} '${p}'`), { code: 'ENOSPC', path: p });
  /** A store directory that is absent because the store under its name was moved aside. */
  const movedAway = (p: string): boolean => !nodeFs.existsSync(p)
    && nodeFs.existsSync(nodePath.dirname(p))
    && nodeFs.readdirSync(nodePath.dirname(p)).some((n) => n.startsWith(`${nodePath.basename(p)}.replaced-`));
  return {
    ...actual,
    mkdir: vi.fn(async (p: unknown, ...rest: unknown[]) => {
      if (failing.step === 'store-directory' && typeof p === 'string' && movedAway(p)) throw noSpace('mkdir', p);
      return (actual.mkdir as (...a: unknown[]) => Promise<unknown>)(p, ...rest);
    }),
    writeFile: vi.fn(async (p: unknown, ...rest: unknown[]) => {
      if (failing.step === 'store-record' && typeof p === 'string' && nodePath.basename(p).startsWith('.target.json.')) {
        throw noSpace('open', p);
      }
      return (actual.writeFile as (...a: unknown[]) => Promise<unknown>)(p, ...rest);
    }),
  };
});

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
  failing.step = undefined;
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

/** The one line, for a store moved to `aside` by `mover`: `--fix`, or the command that took the backup. */
const setAsideLine = (aside: string, mover = '--fix'): string =>
  'Backup store set aside: the store found under this directory\'s device, inode number and creation time was not '
  + `recorded for this directory, so ${mover} moved it to ${aside}, deleted nothing in it, and started a new one. `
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

  it.each(NEW_STORE_STEPS)('an error raised after the move (%s fails) gives the moved path, and is the error that was raised', async (step) => {
    const target = fixableTree();
    const store = await spoiledStore(target);

    failing.step = step;
    const thrown = await prepareArchiveStore(target).then(() => undefined, (err: unknown) => err);
    failing.step = undefined;

    expect(thrown, 'the step did not fail; this cell measures nothing').toBeInstanceOf(Error);
    expect(thrown).toMatchObject({ code: 'ENOSPC', message: expect.stringMatching(/^ENOSPC: no space left on device, /) });
    const aside = setAsideFrom(store);
    expect(aside, 'the store was not moved before the step failed; this cell measures nothing').toHaveLength(1);
    expect(archiveStoreSetAsideOf(thrown), 'the error does not say where the store went').toBe(aside[0]);
    // The path is told beside the error: the error has the fields it was raised with.
    expect(Object.keys(thrown as object).sort()).toEqual(['code', 'path']);
    // The store set aside is the one that was there, whole.
    expect(readFileSync(path.join(aside[0], 'target.json'), 'utf-8')).toBe(SPOILED_RECORD);
    expect(readFileSync(path.join(aside[0], RUN, 'kept.txt'), 'utf-8')).toBe('a copy an earlier run took\n');
    expect(existsSync(path.join(store, 'target.json')), 'the new store was recorded; this cell measures nothing').toBe(false);

    // The next call makes the new store and moves nothing more.
    expect(await prepareArchiveStore(target)).toEqual({ dir: store });
    expect(setAsideFrom(store)).toEqual(aside);
  });

  it('an error raised with no store moved gives no path, and neither does a value it did not throw', async () => {
    const target = fixableTree();

    failing.step = 'store-record';
    const thrown = await prepareArchiveStore(target).then(() => undefined, (err: unknown) => err);
    failing.step = undefined;

    expect(thrown, 'the record was written; this cell measures nothing').toMatchObject({ code: 'ENOSPC' });
    expect(setAsideFrom(await storeDirOf(target))).toEqual([]);
    expect(archiveStoreSetAsideOf(thrown)).toBeUndefined();
    expect(archiveStoreSetAsideOf(new Error('another error'))).toBeUndefined();
    expect(archiveStoreSetAsideOf('not an error')).toBeUndefined();
    expect(archiveStoreSetAsideOf(undefined)).toBeUndefined();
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
    { channel: 'fix-all --json', args: (t: string) => ['fix-all', t, '--json'] },
    { channel: 'harden-soul --json', args: (t: string) => ['harden-soul', t, '--json'] },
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

  // `--fix` runs under every format. A report whose format has no field for
  // the path is the document on stdout, so the line goes to stderr, where the
  // `-b` reports of the same formats print it.
  it.each(['sarif', 'html', 'asff'])('secure --fix --format %s: prints the line on stderr, outside the document', async (format) => {
    const target = fixableTree();
    const store = await spoiledStore(target);

    const run = hma(['secure', target, ...FIX_ARGS, '--format', format]);
    const aside = onlySetAside(store);

    expect(setAsideLines(run.stderr)).toEqual([setAsideLine(aside)]);
    expect(setAsideLines(run.stdout)).toEqual([]);
    expect(run.stdout).not.toContain(path.basename(aside));
    if (format === 'html') expect(run.stdout).toMatch(/<html[\s>]/i);
    else expect(() => JSON.parse(run.stdout)).not.toThrow();
  }, 300_000);

  // The commands that take a backup outside a `secure` scan prepare the same
  // store, so they move one that was not recorded for the directory too.
  const BACKUPS_OUTSIDE_A_SCAN = [
    {
      command: 'fix-all',
      args: (t: string) => ['fix-all', t],
      reached: (run: Spawned) => expect(run.stdout, 'the run kept no backup; this cell measures nothing').toContain('Backup: the files Credential Protection rewrote or created.'),
      refused: (run: Spawned) => expect(run.stdout, 'the write was not refused; this cell measures nothing').toContain('This run kept no backup.'),
    },
    {
      command: 'harden-soul',
      args: (t: string) => ['harden-soul', t],
      reached: (run: Spawned) => expect(run.stdout, 'the run kept no backup; this cell measures nothing').toMatch(/Undo: +hackmyagent rollback /),
      refused: (run: Spawned) => expect(run.stderr, 'the write was not refused; this cell measures nothing').toContain('harden-soul did NOT modify anything.'),
    },
  ];

  it.each(BACKUPS_OUTSIDE_A_SCAN)('$command: prints the line once on stdout, naming the command that moved the store', async ({ command, args, reached }) => {
    const target = fixableTree();
    const store = await spoiledStore(target);

    const run = hma(args(target));
    const aside = onlySetAside(store);

    reached(run);
    expect(setAsideLines(run.stdout)).toEqual([setAsideLine(aside, command)]);
    expect(setAsideLines(run.stderr)).toEqual([]);

    const later = hma(args(target));
    expect(setAsideFrom(store), 'a later run moved the store this run made').toEqual([aside]);
    expect(setAsideLines(later.stdout + later.stderr), 'a later run repeated the line for a store it did not move').toEqual([]);
  }, 300_000);

  it.each(BACKUPS_OUTSIDE_A_SCAN)('$command, when the new store could not be made after the store was moved: prints the line on stdout', async ({ command, args, refused }) => {
    const target = fixableTree();
    const store = await spoiledStore(target);
    const config = readFileSync(path.join(target, 'config.json'), 'utf-8');

    const run = hma(args(target), newStoreFailsAt('store-directory'));
    const aside = onlySetAside(store);

    refused(run);
    expect(existsSync(path.join(store, 'target.json')), 'the new store was recorded; this cell measures nothing').toBe(false);
    expect(readFileSync(path.join(target, 'config.json'), 'utf-8'), 'a file was rewritten with no backup').toBe(config);
    expect(existsSync(path.join(target, 'SOUL.md')), 'a file was written with no backup').toBe(false);
    expect(setAsideLines(run.stdout)).toEqual([setAsideLine(aside, command)]);
    expect(setAsideLines(run.stderr)).toEqual([]);
    expect(readFileSync(path.join(aside, RUN, 'kept.txt'), 'utf-8')).toBe('a copy an earlier run took\n');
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

  /**
   * Node arguments that make the run's new store fail after the store before
   * it was moved aside: creating the new store's directory, or writing its
   * `target.json`, ends as a full disk would end it. The run has moved a store
   * and has no store to take a backup in.
   */
  function newStoreFailsAt(step: NewStoreStep): string[] {
    const preload = path.join(tempDir('hma-1035-preload-'), `${step}-fails.cjs`);
    writeFileSync(preload, [
      'const fs = require(\'node:fs\');',
      'const path = require(\'node:path\');',
      'const root = process.env.HMA_BACKUP_HOME;',
      `const step = ${JSON.stringify(step)};`,
      'const noSpace = (call, p) => Object.assign(',
      '  new Error(`ENOSPC: no space left on device, ${call} \'${p}\'`), { code: \'ENOSPC\', path: p });',
      'const inStoreRoot = (p) => typeof p === \'string\' && p.startsWith(root + path.sep);',
      '// A store directory that is absent because the store under its name was moved aside.',
      'const movedAway = (p) => !fs.existsSync(p) && fs.existsSync(path.dirname(p))',
      '  && fs.readdirSync(path.dirname(p)).some((n) => n.startsWith(path.basename(p) + \'.replaced-\'));',
      'const mkdir = fs.promises.mkdir;',
      'fs.promises.mkdir = async function (p, ...rest) {',
      '  if (step === \'store-directory\' && inStoreRoot(p) && movedAway(p)) throw noSpace(\'mkdir\', p);',
      '  return mkdir.call(this, p, ...rest);',
      '};',
      'const writeFile = fs.promises.writeFile;',
      'fs.promises.writeFile = async function (p, ...rest) {',
      '  if (step === \'store-record\' && inStoreRoot(p) && path.basename(p).startsWith(\'.target.json.\')) {',
      '    throw noSpace(\'open\', p);',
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
  const TEXT_REPORTS_OF_A_FAILED_BACKUP = [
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
  ];

  it.each(TEXT_REPORTS_OF_A_FAILED_BACKUP)('$channel, when the backup failed after the store was moved: prints the line on stdout', async ({ tree, args, reached }) => {
    const target = tree();
    const store = await spoiledStore(target);

    const run = hma(args(target), backupFailsAtItsManifest());
    const aside = onlySetAside(store);

    reached(run);
    expect(run.stdout, 'the run took a backup; this cell measures nothing').not.toContain('Backup created:');
    expect(setAsideLines(run.stdout)).toEqual([setAsideLine(aside)]);
    expect(setAsideLines(run.stderr)).toEqual([]);
  }, 300_000);

  // The new store is made after the store before it is moved. A run that
  // could not make its directory, or write its record, has moved a store and
  // has none to take a backup in: each report names the store it moved.
  it.each(NEW_STORE_STEPS.flatMap((step) => TEXT_REPORTS_OF_A_FAILED_BACKUP.map((report) => [
    `${report.channel}, when the new store could not be made after the store was moved (${step} fails)`,
    { step, ...report },
  ] as const)))(
    '%s: prints the line on stdout',
    async (_title, { step, tree, args, reached }) => {
      const target = tree();
      const store = await spoiledStore(target);

      const run = hma(args(target), newStoreFailsAt(step));
      const aside = onlySetAside(store);

      reached(run);
      expect(run.stdout, 'the run took a backup; this cell measures nothing').not.toContain('Backup created:');
      expect(existsSync(path.join(store, 'target.json')), 'the new store was recorded; this cell measures nothing').toBe(false);
      expect(setAsideLines(run.stdout)).toEqual([setAsideLine(aside)]);
      expect(setAsideLines(run.stderr)).toEqual([]);
      // The store set aside is the one that was there, whole.
      expect(readFileSync(path.join(aside, 'target.json'), 'utf-8')).toBe(SPOILED_RECORD);
      expect(readFileSync(path.join(aside, RUN, 'kept.txt'), 'utf-8')).toBe('a copy an earlier run took\n');
    },
    300_000,
  );

  // The same runs under a format whose document has no field for the path:
  // the line is on stderr, backup or no backup.
  const DOCUMENT_REPORTS = [
    ...['sarif', 'html', 'asff'].map((format) => ({
      channel: `secure --fix --format ${format}`,
      args: (t: string) => ['secure', t, ...FIX_ARGS, '--format', format],
    })),
    ...['sarif', 'html', 'asp'].map((format) => ({
      channel: `secure -b oasb-1 --fix --format ${format}`,
      args: (t: string) => ['secure', t, '-b', 'oasb-1', '--fix', '--format', format],
    })),
  ];

  it.each(DOCUMENT_REPORTS)('$channel, when the new store could not be made after the store was moved: prints the line on stderr', async ({ args }) => {
    const target = fixableTree();
    const store = await spoiledStore(target);
    const config = readFileSync(path.join(target, 'config.json'), 'utf-8');

    const run = hma(args(target), newStoreFailsAt('store-directory'));
    const aside = onlySetAside(store);

    expect(existsSync(path.join(store, 'target.json')), 'the new store was recorded; this cell measures nothing').toBe(false);
    expect(readFileSync(path.join(target, 'config.json'), 'utf-8'), 'a fix was written with no backup').toBe(config);
    expect(run.stderr, 'the run took a backup; this cell measures nothing').not.toContain('Backup created:');
    expect(setAsideLines(run.stderr)).toEqual([setAsideLine(aside)]);
    expect(setAsideLines(run.stdout)).toEqual([]);
  }, 300_000);

  it.each(NEW_STORE_STEPS)('secure --fix --json, when the new store could not be made after the store was moved (%s fails): the document and stderr carry nothing about the store set aside', async (step) => {
    const target = fixableTree();
    const store = await spoiledStore(target);

    const run = hma(['secure', target, ...FIX_ARGS, '--json'], newStoreFailsAt(step));
    const aside = onlySetAside(store);

    expect(run.stdout, 'the run did not report the failed backup; this cell measures nothing').toContain('FIX-BACKUP-FAILED');
    expect(run.stdout).not.toMatch(/"[^"]*(aside|replaced)[^"]*":/i);
    expect(run.stdout).not.toContain(path.basename(aside));
    expect(() => JSON.parse(run.stdout)).not.toThrow();
    expect(setAsideLines(run.stdout + run.stderr)).toEqual([]);
  }, 300_000);

  /**
   * Node arguments that end the scan with an error once it has run: the store
   * is moved as the scan starts its backup, so the run has moved a store and
   * prints no report.
   */
  const SCAN_ERROR = 'the scan ended here';
  function scanEndsWithAnError(): string[] {
    const preload = path.join(tempDir('hma-1035-preload-'), 'scan-ends-with-an-error.cjs');
    writeFileSync(preload, [
      `const { HardeningScanner } = require(${JSON.stringify(path.join(path.dirname(CLI), 'hardening', 'scanner.js'))});`,
      'const scan = HardeningScanner.prototype.scan;',
      'HardeningScanner.prototype.scan = async function (...args) {',
      '  await scan.apply(this, args);',
      `  throw new Error(${JSON.stringify(SCAN_ERROR)});`,
      '};',
      '',
    ].join('\n'));
    return ['--require', preload];
  }

  it.each([
    { channel: 'secure --fix', args: (t: string) => ['secure', t, ...FIX_ARGS] },
    { channel: 'secure --fix --format sarif', args: (t: string) => ['secure', t, ...FIX_ARGS, '--format', 'sarif'] },
    { channel: 'secure-openclaw --fix', args: (t: string) => ['secure-openclaw', '--fix', t] },
  ])('$channel, when the run ended with an error after the store was moved: prints the line once on stderr, before the error', async ({ args }) => {
    const target = fixableTree();
    const store = await spoiledStore(target);

    const run = hma(args(target), scanEndsWithAnError());
    const aside = onlySetAside(store);

    expect(run.status).toBe(1);
    const stderr = run.stderr.split('\n');
    expect(stderr, 'the run did not end with the error; this cell measures nothing').toContain(`Error: ${SCAN_ERROR}`);
    expect(setAsideLines(run.stderr)).toEqual([setAsideLine(aside)]);
    expect(stderr.indexOf(setAsideLine(aside))).toBeLessThan(stderr.indexOf(`Error: ${SCAN_ERROR}`));
    expect(setAsideLines(run.stdout)).toEqual([]);
  }, 300_000);

  it.each([
    { channel: 'secure --fix --json', args: (t: string) => ['secure', t, ...FIX_ARGS, '--json'] },
    { channel: 'secure-openclaw --fix --json', args: (t: string) => ['secure-openclaw', '--fix', '--json', t] },
  ])('$channel, when the run ended with an error after the store was moved: stdout and stderr carry nothing about the store set aside', async ({ args }) => {
    const target = fixableTree();
    const store = await spoiledStore(target);

    const run = hma(args(target), scanEndsWithAnError());
    onlySetAside(store);

    expect(run.stderr, 'the run did not end with the error; this cell measures nothing').toContain(`Error: ${SCAN_ERROR}`);
    expect(setAsideLines(run.stdout + run.stderr)).toEqual([]);
  }, 300_000);

  it('secure --fix, when the run ended with an error and moved no store: prints no line', () => {
    const target = fixableTree();

    const run = hma(['secure', target, ...FIX_ARGS], scanEndsWithAnError());

    expect(run.stderr, 'the run did not end with the error; this cell measures nothing').toContain(`Error: ${SCAN_ERROR}`);
    expect(setAsideLines(run.stdout + run.stderr)).toEqual([]);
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
