/**
 * `secure --benchmark` never finished on a tree with a named pipe at a path a
 * check reads.
 *
 * #1403 kept the root-listing checks from opening a top-level FIFO, but every
 * check that reads a fixed name (`.env`, `CLAUDE.md`, `.claude/settings.json`)
 * and the semantic layer's governance-file read still opened it with a plain
 * `O_RDONLY`, and `open(2)` on a FIFO with no writer waits for one forever.
 * Reads of the scanned tree now open with `O_NONBLOCK`: `withoutWaiting` over the tracked
 * namespace, used by the hardening scanner, and `readFileSyncWithoutWaiting`. Nothing is filtered, so:
 *
 *   (a) on a regular file both return exactly what `fs.readFile` /
 *       `fs.readFileSync` return, for each encoding shape the scanner passes;
 *   (b) a path that cannot be opened rejects with the same code, syscall and
 *       path as before, and a directory with the same `EISDIR`;
 *   (c) a FIFO with no writer reads as empty, and the bytes a writer left in
 *       one are read;
 *   (d) a FIFO whose writer has nothing ready rejects with `EAGAIN` and is
 *       recorded as an unread input, not as a read;
 *   (e) the hardening scan, the semantic layer and `secure --benchmark`
 *       through the built CLI finish on a tree with FIFOs at those names, and
 *       a finding on a readable file beside them is still reported.
 */
import { describe, it, expect, beforeAll, afterEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fsSync from 'node:fs';
import * as realFs from 'node:fs/promises';
import * as path from 'node:path';
import { fs as trackedNamespace } from '../../src/hardening/tracked-fs';
import { readFileSyncWithoutWaiting, withoutWaiting } from '../../src/hardening/read-without-waiting';

const trackedFs = withoutWaiting(trackedNamespace);
import { CoverageLedger, withActiveLedger } from '../../src/hardening/coverage-ledger';
import { HardeningScanner } from '../../src/hardening/scanner';
import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const canMkfifo = process.platform !== 'win32' && spawnSync('mkfifo', ['--version']).error === undefined;

const PROBE_PACKAGE = '{"name":"probe","version":"1.0.0"}\n';
const LOGS_PASSWORD = 'export function login(password: string): void { console.log(password); }\n';
/** Not ASCII, and not valid UTF-8 at the end, so each encoding shape is told apart. */
const BYTES = Buffer.concat([Buffer.from('# Agent rules\nnaïve — ok\n', 'utf-8'), Buffer.from([0xff, 0xfe])]);

/** Names the checks and the semantic layer read by name, plus source under `src/`. */
const FIFO_NAMES = [
  '.env', '.env.local', 'CLAUDE.md', 'AGENTS.md', 'SOUL.md', '.cursorrules', '.mcp.json', 'mcp.json',
  'Dockerfile', '.npmrc', '.gitignore', '.claude/settings.json', '.cursor/mcp.json',
  '.opena2a/policy.yaml', 'skills/x/SKILL.md', 'src/inner.ts', 'src/pipe',
];

function mkfifo(p: string): void {
  fsSync.mkdirSync(path.dirname(p), { recursive: true });
  const made = spawnSync('mkfifo', [p]);
  if (made.status !== 0) throw new Error(`mkfifo failed: ${made.stderr}`);
}

function project(files: Record<string, string>, fifos: string[]): string {
  const dir = tempDir('hma-pipe-');
  for (const [rel, content] of Object.entries(files)) fsSync.writeFileSync(path.join(dir, rel), content);
  for (const rel of fifos) mkfifo(path.join(dir, rel));
  return dir;
}

/**
 * Fails instead of waiting: a read that blocks on `open(2)` never settles.
 * Every FIFO made here is released in `afterEach`, so a regression that
 * blocks a thread-pool thread does not hold the worker after the test fails.
 */
function settlesWithin<T>(work: Promise<T>, ms: number, what: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${what} did not settle within ${ms} ms`)), ms);
  });
  return Promise.race([work, late]).finally(() => clearTimeout(timer));
}

const madeFifos: string[] = [];
const openFds: number[] = [];

function fifo(): string {
  const p = path.join(tempDir('hma-pipe-one-'), 'pipe');
  mkfifo(p);
  madeFifos.push(p);
  return p;
}

afterEach(() => {
  for (const fd of openFds.splice(0)) {
    try { fsSync.closeSync(fd); } catch { /* already closed */ }
  }
  // A blocked `open(O_RDONLY)` returns once a writer appears; open one and
  // close it so no thread stays parked on a pipe of this file.
  for (const p of madeFifos.splice(0)) {
    try { fsSync.closeSync(fsSync.openSync(p, fsSync.constants.O_WRONLY | fsSync.constants.O_NONBLOCK)); } catch { /* no reader left */ }
  }
});

async function rejection(work: Promise<unknown>): Promise<NodeJS.ErrnoException> {
  try {
    await work;
  } catch (err) {
    return err as NodeJS.ErrnoException;
  }
  throw new Error('expected a rejection');
}

function thrown(work: () => unknown): NodeJS.ErrnoException {
  try {
    work();
  } catch (err) {
    return err as NodeJS.ErrnoException;
  }
  throw new Error('expected a throw');
}

describe('(a) a regular file reads as it did through fs.readFile', () => {
  it('the tracked readFile returns the same bytes for each encoding shape', async () => {
    const file = path.join(tempDir('hma-pipe-reg-'), 'CLAUDE.md');
    fsSync.writeFileSync(file, BYTES);
    expect(await trackedFs.readFile(file, 'utf-8')).toBe(await realFs.readFile(file, 'utf-8'));
    expect(await trackedFs.readFile(file, 'utf8')).toBe(await realFs.readFile(file, 'utf8'));
    expect(await trackedFs.readFile(file, { encoding: 'utf-8' })).toBe(await realFs.readFile(file, { encoding: 'utf-8' }));
    expect(await trackedFs.readFile(file, { encoding: 'latin1', flag: 'r' })).toBe(await realFs.readFile(file, { encoding: 'latin1', flag: 'r' }));
    expect((await trackedFs.readFile(file)).equals(await realFs.readFile(file))).toBe(true);
    expect((await trackedFs.readFile(file)).equals(BYTES)).toBe(true);
  });

  it('an empty and a 3 MiB regular file are read whole', async () => {
    const dir = tempDir('hma-pipe-size-');
    const empty = path.join(dir, 'empty');
    const big = path.join(dir, 'big');
    fsSync.writeFileSync(empty, '');
    const bigBytes = Buffer.alloc(3 * 1024 * 1024, 'a');
    fsSync.writeFileSync(big, bigBytes);
    expect(await trackedFs.readFile(empty, 'utf-8')).toBe('');
    expect((await trackedFs.readFile(big)).equals(bigBytes)).toBe(true);
    expect(readFileSyncWithoutWaiting(empty, 'utf-8')).toBe('');
    expect(readFileSyncWithoutWaiting(big).equals(bigBytes)).toBe(true);
  });

  it('readFileSyncWithoutWaiting returns the same bytes as fs.readFileSync', () => {
    const file = path.join(tempDir('hma-pipe-reg-'), 'CLAUDE.md');
    fsSync.writeFileSync(file, BYTES);
    expect(readFileSyncWithoutWaiting(file, 'utf-8')).toBe(fsSync.readFileSync(file, 'utf-8'));
    expect(readFileSyncWithoutWaiting(file).equals(fsSync.readFileSync(file))).toBe(true);
  });

  it('a file reached through a symbolic link inside the tree is read through it', async () => {
    const dir = tempDir('hma-pipe-link-');
    fsSync.writeFileSync(path.join(dir, 'real.md'), BYTES);
    fsSync.symlinkSync('real.md', path.join(dir, 'CLAUDE.md'));
    expect((await trackedFs.readFile(path.join(dir, 'CLAUDE.md'))).equals(BYTES)).toBe(true);
    expect(readFileSyncWithoutWaiting(path.join(dir, 'CLAUDE.md')).equals(BYTES)).toBe(true);
  });
});

describe('(b) a path that cannot be read rejects as it did', () => {
  it('a missing path: same code, syscall and path', async () => {
    const missing = path.join(tempDir('hma-pipe-miss-'), '.env');
    const before = await rejection(realFs.readFile(missing, 'utf-8'));
    const after = await rejection(trackedFs.readFile(missing, 'utf-8'));
    expect({ code: after.code, syscall: after.syscall, path: after.path })
      .toEqual({ code: before.code, syscall: before.syscall, path: before.path });
    const syncBefore = thrown(() => fsSync.readFileSync(missing, 'utf-8'));
    const syncAfter = thrown(() => readFileSyncWithoutWaiting(missing, 'utf-8'));
    expect({ code: syncAfter.code, syscall: syncAfter.syscall, path: syncAfter.path })
      .toEqual({ code: syncBefore.code, syscall: syncBefore.syscall, path: syncBefore.path });
  });

  it('a directory: EISDIR, as before', async () => {
    const dir = tempDir('hma-pipe-dir-');
    expect((await rejection(realFs.readFile(dir, 'utf-8'))).code).toBe('EISDIR');
    expect((await rejection(trackedFs.readFile(dir, 'utf-8'))).code).toBe('EISDIR');
    expect(thrown(() => readFileSyncWithoutWaiting(dir, 'utf-8')).code).toBe('EISDIR');
  });

  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)('a file at mode 000: EACCES, recorded as an unread input', async () => {
    const dir = tempDir('hma-pipe-mode-');
    const file = path.join(dir, '.env');
    fsSync.writeFileSync(file, 'A=1\n');
    fsSync.chmodSync(file, 0o000);
    try {
      const ledger = new CoverageLedger(dir);
      const err = await withActiveLedger(ledger, () => rejection(trackedFs.readFile(file, 'utf-8')));
      expect(err.code).toBe('EACCES');
      expect(err.path).toBe(file);
      expect(ledger.unreadableInputs).toEqual({ count: 1, codes: { EACCES: 1 }, directories: 0 });
      expect(thrown(() => readFileSyncWithoutWaiting(file, 'utf-8')).code).toBe('EACCES');
    } finally {
      fsSync.chmodSync(file, 0o644);
    }
  });
});

describe.skipIf(!canMkfifo)('(c) a FIFO is read without waiting for a writer', () => {
  it('with no writer, the tracked readFile resolves empty', async () => {
    const p = fifo();
    expect(await settlesWithin(trackedFs.readFile(p, 'utf-8'), 5_000, 'readFile(utf-8)')).toBe('');
    const buf = await settlesWithin(trackedFs.readFile(p), 5_000, 'readFile()');
    expect(buf.length).toBe(0);
  });

  it('the bytes a writer left in the pipe are read', async () => {
    const p = fifo();
    // Hold a read end so the pipe keeps its buffer after the writer closes.
    openFds.push(fsSync.openSync(p, fsSync.constants.O_RDONLY | fsSync.constants.O_NONBLOCK));
    const writer = fsSync.openSync(p, fsSync.constants.O_WRONLY | fsSync.constants.O_NONBLOCK);
    fsSync.writeSync(writer, 'TOKEN=abc\n');
    fsSync.closeSync(writer);
    expect(await settlesWithin(trackedFs.readFile(p, 'utf-8'), 5_000, 'readFile')).toBe('TOKEN=abc\n');
  });

  it('through the built module, readFileSyncWithoutWaiting returns empty and does not hold the process', () => {
    assertDistFresh();
    const p = fifo();
    const run = spawnSync(
      process.execPath,
      ['-e', 'const m=require(process.argv[1]);process.stdout.write(JSON.stringify(m.readFileSyncWithoutWaiting(process.argv[2],"utf-8")))',
        path.join(path.dirname(BUILT_CLI), 'hardening', 'read-without-waiting.js'), p],
      { encoding: 'utf-8', timeout: 15_000 },
    );
    expect(run.error).toBeUndefined();
    expect(run.signal).toBeNull();
    expect(run.status).toBe(0);
    expect(run.stdout).toBe('""');
  });
});

describe.skipIf(!canMkfifo)('(d) a FIFO whose writer has nothing ready', () => {
  it('rejects with EAGAIN and is recorded as an unread input, not a read', async () => {
    const dir = tempDir('hma-pipe-eagain-');
    const p = path.join(dir, '.env');
    mkfifo(p);
    madeFifos.push(p);
    openFds.push(fsSync.openSync(p, fsSync.constants.O_RDONLY | fsSync.constants.O_NONBLOCK));
    openFds.push(fsSync.openSync(p, fsSync.constants.O_WRONLY | fsSync.constants.O_NONBLOCK));
    const ledger = new CoverageLedger(dir);
    const err = await withActiveLedger(ledger, () => settlesWithin(rejection(trackedFs.readFile(p, 'utf-8')), 5_000, 'readFile'));
    expect(err.code).toBe('EAGAIN');
    expect(ledger.unreadableInputs).toEqual({ count: 1, codes: { EAGAIN: 1 }, directories: 0 });
    expect(thrown(() => readFileSyncWithoutWaiting(p, 'utf-8')).code).toBe('EAGAIN');
  });
});

describe.skipIf(!canMkfifo)('(e) scans of a tree with FIFOs at the names the checks read', () => {
  it('the hardening scan finishes and still reports LOG-002 on the readable file beside them', async () => {
    const dir = project({ 'package.json': PROBE_PACKAGE, 'index.ts': LOGS_PASSWORD }, FIFO_NAMES);
    for (const rel of FIFO_NAMES) madeFifos.push(path.join(dir, rel));
    const result = await settlesWithin(new HardeningScanner().scan({ targetDir: dir }), 90_000, 'scan');
    const log = (result.allFindings ?? []).find((f) => f.checkId === 'LOG-002');
    expect(log).toMatchObject({ passed: false, file: 'index.ts' });
  }, 120_000);

  it('the semantic layer finishes on a FIFO at each governance-file name', async () => {
    const dir = project({ 'package.json': PROBE_PACKAGE, 'index.ts': LOGS_PASSWORD }, FIFO_NAMES);
    for (const rel of FIFO_NAMES) madeFifos.push(path.join(dir, rel));
    const ledger = new CoverageLedger(dir);
    const result = await settlesWithin(
      withActiveLedger(ledger, () => runNanoMindScan(dir, [], 'library')),
      90_000,
      'runNanoMindScan',
    );
    expect(result).toBeDefined();
  }, 120_000);
});

describe.skipIf(!canMkfifo)('(e) secure --benchmark through the built CLI', () => {
  beforeAll(assertDistFresh);

  it('finishes with a benchmark rating on a tree with FIFOs at the names the checks read', () => {
    const dir = project({ 'package.json': PROBE_PACKAGE, 'index.ts': LOGS_PASSWORD }, FIFO_NAMES);
    for (const rel of FIFO_NAMES) madeFifos.push(path.join(dir, rel));
    const env: NodeJS.ProcessEnv = { ...process.env, HOME: tempDir('hma-pipe-home-'), NO_COLOR: '1' };
    delete env.ANTHROPIC_API_KEY;
    const run = spawnSync(
      process.execPath,
      [BUILT_CLI, 'secure', dir, '--benchmark', 'oasb-1', '--ci', '--no-registry', '--no-contribute', '--static-only'],
      { encoding: 'utf-8', env, timeout: 180_000 },
    );
    expect(run.error).toBeUndefined();
    expect(run.signal).toBeNull();
    expect([0, 1, 2]).toContain(run.status);
    const text = run.stdout.replace(/\x1b\[[0-9;]*m/g, '');
    expect(text).toMatch(/OASB-1/);
    expect(text).toMatch(/Benchmark rating|Compliance|compliance/);
  }, 200_000);
});
