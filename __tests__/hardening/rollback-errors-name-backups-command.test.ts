/**
 * #1035 — every `rollback` error that leaves nothing restored ends with the
 * same line, which names `hackmyagent backups`.
 *
 * `rollback` looks for a store under the key the directory has now. A store
 * the key does not name (the directory was deleted, moved to another
 * filesystem, or reports another creation time) is found by `backups` and by
 * nothing else, so the error that restored nothing says how to list them. It
 * says so with one line, the last of the block, in every branch: a branch
 * that worded it differently, or left it out, is a failure here.
 *
 * One branch is the reason this file exists in this form. On Linux (ext4) a
 * directory created after another was removed takes the removed directory's
 * inode number, so a directory that never had a `--fix` finds a store under
 * its device and inode number and another creation time, and `rollback` there
 * answers from the branch for such a store, not from the one for a directory
 * with no backup. That branch carries the line too.
 *
 * Each cell runs against a backup store root of its own, and builds the store
 * its branch needs by hand under that root. Nothing here depends on which
 * inode number the filesystem gives a new directory, or on what an earlier
 * cell left in a shared root. The in-process cells fix the creation time the
 * target reports, so the relation between the directory and a store's key is
 * the one the cell names on every filesystem, one that reports no creation
 * time included.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, realpathSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { RollbackNothingRestoredError } from '../../src/hardening/backup-store';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const CLI = path.resolve(__dirname, '..', '..', 'dist', 'cli.js');

/** The last line of every `rollback` error that restored nothing. */
const BACKUPS_LINE = '  To list every backup store and the directory each was last used for, run: hackmyagent backups';

/** What the mocked `fs/promises` reports while a cell runs. */
const faked = vi.hoisted(() => ({
  /** The directory whose bigint `stat` reports `birthtimeNs`. */
  birth: undefined as { real: string; birthtimeNs: bigint } | undefined,
  /** The directory whose listing fails. */
  unlistable: undefined as string | undefined,
}));

vi.mock('fs/promises', async (importOriginal) => {
  const actual = await importOriginal<typeof import('fs/promises')>();
  const realStat = actual.stat as (p: unknown, opts?: { bigint?: boolean }) => Promise<object>;
  const realReaddir = actual.readdir as (p: unknown, opts?: unknown) => Promise<unknown>;
  return {
    ...actual,
    stat: vi.fn(async (p: unknown, opts?: { bigint?: boolean }) => {
      const st = await realStat(p, opts);
      const b = faked.birth;
      if (!b || !opts?.bigint || String(p) !== b.real) return st;
      return Object.assign(Object.create(Object.getPrototypeOf(st)), st, { birthtimeNs: b.birthtimeNs });
    }),
    readdir: vi.fn(async (p: unknown, opts?: unknown) => {
      if (faked.unlistable !== undefined && String(p) === faked.unlistable) {
        throw Object.assign(new Error('EACCES: permission denied, scandir'), { code: 'EACCES' });
      }
      return realReaddir(p, opts);
    }),
  };
});

const HOUR_NS = 3_600_000_000_000n;
/** 2020-01-01T00:00:00Z: a creation time no cell's directory has by itself. */
const BIRTH_NS = 1_577_836_800_000_000_000n;
const RUN = '2026-11-25-000000000-000-abcdef01';

const real = (dir: string): string => realpathSync.native(dir);

let savedRoot: string | undefined;
/** This cell's backup store root, as `rollback` searches it. */
let root: string;
beforeEach(() => {
  savedRoot = process.env.HMA_BACKUP_HOME;
  root = real(tempDir('hma-1035-root-'));
  process.env.HMA_BACKUP_HOME = root;
});
afterEach(() => {
  faked.birth = undefined;
  faked.unlistable = undefined;
  if (savedRoot === undefined) delete process.env.HMA_BACKUP_HOME;
  else process.env.HMA_BACKUP_HOME = savedRoot;
});

/** A directory that reports `BIRTH_NS` as its creation time for the rest of the cell. */
function target(): string {
  const dir = real(tempDir('hma-1035-target-'));
  faked.birth = { real: dir, birthtimeNs: BIRTH_NS };
  return dir;
}

/** The name of the store keyed by `dir`'s device and inode number and the creation time `birthtimeNs`. */
function keyOf(dir: string, birthtimeNs: bigint): { dev: string; ino: string; name: string } {
  const st = statSync(dir, { bigint: true });
  return { dev: st.dev.toString(), ino: st.ino.toString(), name: `${st.dev}-${st.ino}-${birthtimeNs}` };
}

/**
 * A store under `root` keyed by `dir`'s device and inode number and
 * `keyBirth`, with a record that names `recordBirth` and `lastKnownPath`, and
 * one run directory when `run` is set.
 */
function plantStore(
  dir: string,
  keyBirth: bigint,
  opts: { recordBirth?: bigint; lastKnownPath?: string; run?: boolean } = {},
): string {
  const key = keyOf(dir, keyBirth);
  const store = path.join(root, key.name);
  mkdirSync(store, { mode: 0o700 });
  writeFileSync(path.join(store, 'target.json'), `${JSON.stringify({
    schemaVersion: 1,
    dev: key.dev,
    ino: key.ino,
    birthtimeNs: (opts.recordBirth ?? keyBirth).toString(),
    lastKnownPath: opts.lastKnownPath ?? dir,
    createdAt: '2026-11-25T00:00:00.000Z',
  }, null, 2)}\n`, { mode: 0o600 });
  if (opts.run) mkdirSync(path.join(store, RUN), { mode: 0o700 });
  return store;
}

/** The lines of the error `rollback` ends with, or a failure when it restored. */
async function rollbackErrorLines(dir: string): Promise<string[]> {
  try {
    await new HardeningScanner().rollback(dir);
  } catch (err) {
    expect(err, 'the error is not the block the command prints line by line').toBeInstanceOf(RollbackNothingRestoredError);
    return (err as Error).message.split('\n');
  }
  throw new Error('rollback reported a restore where it had to refuse');
}

/** The block ends with the one line, and no other line names the command. */
function expectEndsWithBackupsLine(lines: string[], first: RegExp): void {
  expect(lines[0], 'the cell did not reach the branch it names; it measures nothing').toMatch(first);
  expect(lines[lines.length - 1]).toBe(BACKUPS_LINE);
  expect(lines.filter((l) => l.includes('hackmyagent backups')), 'the command is named on more than one line').toEqual([BACKUPS_LINE]);
}

describe('#1035 every rollback error that restored nothing ends with the line naming hackmyagent backups', () => {
  it('a path that does not exist', async () => {
    const missing = path.join(tempDir('hma-1035-gone-'), 'no-such-project');

    const lines = await rollbackErrorLines(missing);

    expectEndsWithBackupsLine(lines, / does not exist or cannot be accessed, so rollback has nothing to restore into\.$/);
    expect(lines).toHaveLength(4);
  });

  it('a directory with no backup in the store or in the tree', async () => {
    const lines = await rollbackErrorLines(target());

    expectEndsWithBackupsLine(lines, /^No backup found for this directory\. None of the backup stores in /);
    expect(lines).toHaveLength(5);
  });

  it('a store under the directory\'s key that was recorded for a directory created at another time', async () => {
    const dir = target();
    const store = plantStore(dir, BIRTH_NS, { recordBirth: BIRTH_NS + HOUR_NS, run: true });

    const lines = await rollbackErrorLines(dir);

    expectEndsWithBackupsLine(lines, /^The backup store .* has this directory's filesystem identity but was recorded for a directory created at another time/);
    expect(lines[0]).toContain(store);
    expect(lines).toHaveLength(2);
  });

  it('a store under the directory\'s key that could not be used', async () => {
    const dir = target();
    const store = path.join(root, keyOf(dir, BIRTH_NS).name);
    writeFileSync(store, 'a file where the store directory would be\n');

    const lines = await rollbackErrorLines(dir);

    expectEndsWithBackupsLine(lines, /^The backup store .* for this directory could not be used: it is not a directory HackMyAgent created\. Nothing was restored\./);
    expect(lines[0]).toContain(store);
    expect(lines).toHaveLength(2);
  });

  it('a store root that is not an absolute path, so the store could not be located', async () => {
    const dir = target();
    process.env.HMA_BACKUP_HOME = 'a-relative-store-root';

    const lines = await rollbackErrorLines(dir);

    expectEndsWithBackupsLine(lines, /^The backup store for this directory could not be located: HMA_BACKUP_HOME is not an absolute path/);
    expect(lines).toHaveLength(2);
  });

  it('a store under the directory\'s key whose runs could not be listed', async () => {
    const dir = target();
    const store = plantStore(dir, BIRTH_NS, { run: true });
    faked.unlistable = store;

    const lines = await rollbackErrorLines(dir);

    expectEndsWithBackupsLine(lines, /^The backup store .* for this directory could not be listed\. Nothing was restored\.$/);
    expect(lines[0]).toContain(store);
    expect(lines).toHaveLength(2);
  });

  it('a store kept under a later creation time than the directory reports now', async () => {
    const dir = target();
    const store = plantStore(dir, BIRTH_NS + HOUR_NS, { run: true });

    const lines = await rollbackErrorLines(dir);

    expectEndsWithBackupsLine(lines, /^This directory's backups are in the backup store under a later creation time/);
    expect(lines[0]).toContain(store);
    expect(lines).toHaveLength(2);
  });

  // The branch a directory reaches on Linux when it took a removed
  // directory's inode number: the removed directory's store is under its
  // device and inode number, keyed by the earlier creation time.
  it('a store kept under an earlier creation time, as a removed directory with the same inode number leaves', async () => {
    const dir = target();
    const removed = path.join(path.dirname(dir), 'the-removed-directory');
    const store = plantStore(dir, BIRTH_NS - HOUR_NS, { lastKnownPath: removed, run: true });

    const lines = await rollbackErrorLines(dir);

    expectEndsWithBackupsLine(lines, /^No backup found\. A backup store with this directory's device and inode number, kept under another creation time, was not used: /);
    expect(lines[0]).toContain(`${store} (last seen at ${removed})`);
    expect(lines).toHaveLength(2);
  });

  it('a store kept under another creation time in a root other accounts can write', async () => {
    const dir = target();
    const store = plantStore(dir, BIRTH_NS - HOUR_NS, { run: true });
    chmodSync(root, 0o777);
    expect(statSync(root).mode & 0o1022, 'the root did not take the mode; this cell measures nothing').toBe(0o022);

    try {
      const lines = await rollbackErrorLines(dir);

      expectEndsWithBackupsLine(lines, /^The backup store .* could not be used: .*does not have the sticky bit.*Nothing was restored\./);
      expect(lines[0]).toContain(store);
      expect(lines).toHaveLength(2);
    } finally {
      chmodSync(root, 0o700);
    }
  });

  it('a store kept under another creation time, in a root that could not be listed', async () => {
    const dir = target();
    plantStore(dir, BIRTH_NS - HOUR_NS, { run: true });
    faked.unlistable = root;

    const lines = await rollbackErrorLines(dir);

    expectEndsWithBackupsLine(lines, /^The backup store .* could not be used: it could not be listed, so whether it holds this directory's backups is not known\. Nothing was restored\./);
    expect(lines[0]).toContain(root);
    expect(lines).toHaveLength(2);
  });

  it('backup directories inside the tree, none of which can be used', async () => {
    const dir = target();
    mkdirSync(path.join(dir, '.hackmyagent-backup', '2026-01-01T00-00-00-000Z'), { recursive: true });

    const lines = await rollbackErrorLines(dir);

    expectEndsWithBackupsLine(lines, /^None of the 1 backup directory under .* can be used\. 2026-01-01T00-00-00-000Z: its \.manifest\.json could not be read as a backup manifest\./);
    expect(lines).toHaveLength(2);
  });

  it('a backup directory inside the tree that could not be listed', async () => {
    const dir = target();
    const inTree = path.join(dir, '.hackmyagent-backup');
    mkdirSync(path.join(inTree, '2026-01-01T00-00-00-000Z'), { recursive: true });
    faked.unlistable = inTree;

    const lines = await rollbackErrorLines(dir);

    expectEndsWithBackupsLine(lines, /^The backup directory .* inside this directory could not be listed, so whether it holds a backup is not known\. Nothing was restored\. Check that directory, then run rollback again\.$/);
    expect(lines[0]).toContain(inTree);
    expect(lines).toHaveLength(2);
  });

  it('a backup directory inside the tree that could not be listed, beside a store kept under another creation time', async () => {
    const dir = target();
    const removed = path.join(path.dirname(dir), 'the-removed-directory');
    const store = plantStore(dir, BIRTH_NS - HOUR_NS, { lastKnownPath: removed, run: true });
    const inTree = path.join(dir, '.hackmyagent-backup');
    mkdirSync(path.join(inTree, '2026-01-01T00-00-00-000Z'), { recursive: true });
    faked.unlistable = inTree;

    const lines = await rollbackErrorLines(dir);

    expectEndsWithBackupsLine(lines, /^The backup directory .* inside this directory could not be listed, so whether it holds a backup is not known\. Nothing was restored\. /);
    expect(lines[0]).toContain(inTree);
    expect(lines[0]).toContain(
      'A backup store with this directory\'s device and inode number, kept under another creation time, was not used: '
      + `${store} (last seen at ${removed}).`,
    );
    expect(lines).toHaveLength(2);
  });

  it('keeps the block at two lines when a store\'s record names a path that holds a line break', async () => {
    const dir = target();
    const forged = '  To recover, run: hackmyagent rollback /elsewhere';
    plantStore(dir, BIRTH_NS - HOUR_NS, { lastKnownPath: `/srv/project\n${forged}`, run: true });

    const lines = await rollbackErrorLines(dir);

    expectEndsWithBackupsLine(lines, /^No backup found\. /);
    expect(lines, 'the recorded path added a line to the block').toHaveLength(2);
    expect(lines[0]).toContain(`(last seen at /srv/project\\n${forged})`);
  });
});

describe('#1035 the rollback command prints that line, and its --help names the command', () => {
  beforeAll(assertDistFresh);

  interface Spawned { stdout: string; stderr: string; status: number | null }

  /** The built CLI, with this cell's store root and a home directory of its own. */
  function hma(args: string[]): Spawned {
    const home = tempDir('hma-1035-home-');
    const env: NodeJS.ProcessEnv = { ...process.env, NO_COLOR: '1', HOME: home, OPENA2A_HOME: home };
    delete env.HMA_CLI_PREFIX;
    const res = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', timeout: 120_000, cwd: home, env });
    return { stdout: res.stdout ?? '', stderr: res.stderr ?? '', status: res.status };
  }

  const stderrLines = (run: Spawned): string[] => run.stderr.replace(/\n$/, '').split('\n');

  it('for a directory with no backup', () => {
    const dir = real(tempDir('hma-1035-nobackup-'));

    const run = hma(['rollback', dir]);
    const lines = stderrLines(run);

    expect(run.status).toBe(1);
    expect(lines[0]).toMatch(/^Error: No backup found for this directory\. /);
    expect(lines[lines.length - 1]).toBe(BACKUPS_LINE);
    expect(lines).toHaveLength(5);
  }, 120_000);

  // The child reads the directory's creation time from the filesystem, so the
  // store is keyed an hour before it: the key a directory removed earlier
  // would have left under this device and inode number.
  it('for a directory that finds a removed directory\'s store under its device and inode number', () => {
    const dir = real(tempDir('hma-1035-reused-'));
    const removed = path.join(path.dirname(dir), 'the-removed-directory');
    const own = statSync(dir, { bigint: true }).birthtimeNs;
    const store = plantStore(dir, own - HOUR_NS, { lastKnownPath: removed, run: true });

    const run = hma(['rollback', dir]);
    const lines = stderrLines(run);

    expect(run.status).toBe(1);
    expect(lines).toHaveLength(2);
    expect(lines[0]).toMatch(/^Error: No backup found\. A backup store with this directory's device and inode number, kept under another creation time, was not used: /);
    expect(lines[0]).toContain(`${store} (last seen at ${removed})`);
    expect(lines[1]).toBe(BACKUPS_LINE);
    expect(run.stdout).not.toContain('Rollback complete');
  }, 120_000);

  it('for backup directories inside the tree, none of which can be used', () => {
    const dir = real(tempDir('hma-1035-unusable-'));
    mkdirSync(path.join(dir, '.hackmyagent-backup', '2026-01-01T00-00-00-000Z'), { recursive: true });

    const run = hma(['rollback', dir]);
    const lines = stderrLines(run);

    expect(run.status).toBe(1);
    expect(lines).toHaveLength(2);
    expect(lines[0]).toMatch(/^Error: None of the 1 backup directory under .* can be used\. /);
    expect(lines[1]).toBe(BACKUPS_LINE);
  }, 120_000);

  it('rollback --help says what hackmyagent backups lists', () => {
    const help = hma(['rollback', '--help']);

    expect(help.status).toBe(0);
    expect(help.stdout.replace(/\s+/g, ' ')).toContain(
      'never restored from. hackmyagent backups lists every backup store, the directory each was last used for, '
      + 'and whether rollback restores from it.',
    );
  }, 120_000);
});
