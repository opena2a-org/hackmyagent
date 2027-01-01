/**
 * `socketDir` (__tests__/helpers/temp-dir.ts) is where a test puts a Unix
 * socket. A socket's path has to fit `sun_path` (104 bytes on macOS, 108 on
 * Linux), and a host may allow writes only under TMPDIR. So the directory's
 * parent is the first of three under which the path of `daemon.sock` is at
 * most SOCKET_PATH_MAX_BYTES bytes: the temporary directory TMPDIR names now,
 * the one the process started with, then `/tmp` as the last resort.
 * `socketDirParent` names that parent without making a directory.
 *
 * Every case here sets TMPDIR itself, so each asserts the same on every host.
 */
import { describe, expect, it } from 'vitest';
import { existsSync, mkdirSync, statSync } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { SOCKET_NAME, SOCKET_PATH_MAX_BYTES, socketDir, socketDirParent, tempDir } from '../helpers/temp-dir';

/** The temporary directory this file's process started with: no test has changed TMPDIR yet. */
const STARTED_WITH = os.tmpdir();

// Short on purpose: the prefix is part of the socket's path, and the cases at
// the limit need room for a directory of their own under TMPDIR.
const PREFIX = 'sd-';
/** The socket's path under a TMPDIR, minus the TMPDIR itself. */
const SUFFIX = path.join('/', `${PREFIX}XXXXXX`, SOCKET_NAME);
const socketPathBytes = (tmp: string): number => Buffer.byteLength(tmp + SUFFIX);

/** What `run` answers in a process whose TMPDIR is `tmp`. */
function withTmpdir<T>(tmp: string, run: () => T): T {
  const saved = process.env.TMPDIR;
  process.env.TMPDIR = tmp;
  try {
    expect(os.tmpdir()).toBe(tmp);
    return run();
  } finally {
    if (saved === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = saved;
  }
}

/** `socketDir(PREFIX)` as a process whose TMPDIR is `tmp` gets it. */
const socketDirWithTmpdir = (tmp: string): string => withTmpdir(tmp, () => socketDir(PREFIX));

/**
 * A directory short enough to stand in for a short TMPDIR, with room below
 * the limit for a padding directory of `padBytes` bytes inside it. Its parent
 * is the one `socketDirParent` names for everything that will sit below it:
 * this directory, the padding directory, and the socket directory.
 */
function shortRoot(padBytes = 0): string {
  const root = tempDir('s-', socketDirParent(path.join('s-XXXXXX', 'x'.repeat(padBytes), PREFIX)));
  expect(socketPathBytes(path.join(root, 'x'.repeat(padBytes)))).toBeLessThanOrEqual(SOCKET_PATH_MAX_BYTES);
  return root;
}

/** A TMPDIR whose socket path is exactly `bytes` long; `pad` is the padding character. */
function tmpdirForSocketPathOf(bytes: number, pad = 'x'): string {
  // At least two bytes of padding at the limit.
  const root = shortRoot(2);
  const padBytes = bytes - socketPathBytes(root) - 1;
  const padCharBytes = Buffer.byteLength(pad);
  const dir = path.join(root, pad.repeat(Math.floor(padBytes / padCharBytes)) + 'x'.repeat(padBytes % padCharBytes));
  mkdirSync(dir);
  expect(socketPathBytes(dir)).toBe(bytes);
  return dir;
}

/** A TMPDIR so long that the socket's path under it passes the limit. */
function longTmpdir(): string {
  const tmp = tempDir(`socket-dir-long-${'x'.repeat(80)}-`);
  expect(socketPathBytes(tmp)).toBeGreaterThan(SOCKET_PATH_MAX_BYTES);
  return tmp;
}

function isNewDirectoryUnder(dir: string, parent: string): void {
  expect(path.dirname(dir)).toBe(parent);
  expect(path.basename(dir)).toMatch(new RegExp(`^${PREFIX}[A-Za-z0-9]{6}$`));
  expect(statSync(dir).isDirectory()).toBe(true);
}

/**
 * `dir` is a new directory under the parent the rule names for a process
 * whose TMPDIR is `tmp`, and that parent is not `tmp`.
 */
function isNewDirectoryOutside(dir: string, tmp: string): void {
  const parent = socketDirParent(PREFIX, tmp);
  expect(parent).not.toBe(tmp);
  isNewDirectoryUnder(dir, parent);
  expect(Buffer.byteLength(path.join(dir, SOCKET_NAME))).toBeLessThanOrEqual(SOCKET_PATH_MAX_BYTES);
}

describe('socketDirParent', () => {
  // The rule itself, with paths as strings: nothing is read from the host and
  // no directory is made.
  it('names the current TMPDIR, then the TMPDIR the process started with, then /tmp: the first the socket path fits under', () => {
    const below = path.join('/', `${PREFIX}XXXXXX`, SOCKET_NAME);
    /** A parent whose socket path is exactly `bytes` long, padded with `pad`. */
    const parentOf = (bytes: number, pad: string): string => {
      const padBytes = bytes - Buffer.byteLength(below) - 1;
      const padCharBytes = Buffer.byteLength(pad);
      const parent = '/' + pad.repeat(Math.floor(padBytes / padCharBytes)) + 'x'.repeat(padBytes % padCharBytes);
      expect(Buffer.byteLength(parent + below)).toBe(bytes);
      return parent;
    };
    const currentFits = parentOf(SOCKET_PATH_MAX_BYTES, 'c');
    const currentOver = parentOf(SOCKET_PATH_MAX_BYTES + 1, 'c');
    const startingFits = parentOf(SOCKET_PATH_MAX_BYTES, 's');
    const startingOver = parentOf(SOCKET_PATH_MAX_BYTES + 1, 's');

    // Fits under the current one: that one, whatever the starting one is.
    expect(socketDirParent(PREFIX, currentFits, startingFits)).toBe(currentFits);
    expect(socketDirParent(PREFIX, currentFits, startingOver)).toBe(currentFits);
    // Does not fit under the current one and fits under the starting one.
    expect(socketDirParent(PREFIX, currentOver, startingFits)).toBe(startingFits);
    // Fits under neither: the last resort.
    expect(socketDirParent(PREFIX, currentOver, startingOver)).toBe('/tmp');

    // Bytes, not characters: with two-byte padding the path is over the limit
    // in bytes and under it in characters.
    const currentOverInBytes = parentOf(SOCKET_PATH_MAX_BYTES + 2, 'é');
    const startingOverInBytes = parentOf(SOCKET_PATH_MAX_BYTES + 2, 'ü');
    expect((currentOverInBytes + below).length).toBeLessThanOrEqual(SOCKET_PATH_MAX_BYTES);
    expect((startingOverInBytes + below).length).toBeLessThanOrEqual(SOCKET_PATH_MAX_BYTES);
    expect(socketDirParent(PREFIX, currentOverInBytes, startingFits)).toBe(startingFits);
    expect(socketDirParent(PREFIX, currentOverInBytes, startingOverInBytes)).toBe('/tmp');
    expect(socketDirParent(PREFIX, currentFits, startingOverInBytes)).toBe(currentFits);
  });

  it('reads the current TMPDIR at each call and the starting one from before any test changed TMPDIR', () => {
    const long = longTmpdir();
    expect(socketDirParent(PREFIX)).toBe(socketDirParent(PREFIX, STARTED_WITH, STARTED_WITH));
    expect(withTmpdir(long, () => socketDirParent(PREFIX))).toBe(socketDirParent(PREFIX, long, STARTED_WITH));
    const short = shortRoot();
    expect(withTmpdir(short, () => socketDirParent(PREFIX))).toBe(short);
  });
});

describe('socketDir', () => {
  const fromEarlierTest: string[] = [];

  it('answers a directory under TMPDIR when TMPDIR is short', () => {
    const tmp = shortRoot();
    const dir = socketDirWithTmpdir(tmp);
    isNewDirectoryUnder(dir, tmp);
    expect(Buffer.byteLength(path.join(dir, SOCKET_NAME))).toBeLessThanOrEqual(SOCKET_PATH_MAX_BYTES);
    fromEarlierTest.push(dir);
  });

  it('answers a directory under the parent the rule names, not under TMPDIR, when TMPDIR is so long that the socket path passes the limit', () => {
    const tmp = longTmpdir();
    const dir = socketDirWithTmpdir(tmp);
    isNewDirectoryOutside(dir, tmp);
    fromEarlierTest.push(dir);
  });

  it('removes both directories when the test that made them finishes, as tempDir removes its own', () => {
    expect(fromEarlierTest).toHaveLength(2);
    expect(fromEarlierTest.filter((dir) => existsSync(dir))).toEqual([]);
  });

  it('stays under TMPDIR when the socket path is exactly the limit', () => {
    const tmp = tmpdirForSocketPathOf(SOCKET_PATH_MAX_BYTES);
    isNewDirectoryUnder(socketDirWithTmpdir(tmp), tmp);
  });

  it('moves to the parent the rule names when the socket path is one byte over the limit', () => {
    const tmp = tmpdirForSocketPathOf(SOCKET_PATH_MAX_BYTES + 1);
    isNewDirectoryOutside(socketDirWithTmpdir(tmp), tmp);
  });

  // sun_path is a byte limit: with two-byte padding the path is over it in
  // bytes and under it in characters.
  it('counts bytes, not characters', () => {
    const tmp = tmpdirForSocketPathOf(SOCKET_PATH_MAX_BYTES + 2, 'é');
    expect((tmp + SUFFIX).length).toBeLessThanOrEqual(SOCKET_PATH_MAX_BYTES);
    isNewDirectoryOutside(socketDirWithTmpdir(tmp), tmp);
  });

  it('reads TMPDIR at each call', () => {
    const short = shortRoot();
    const long = longTmpdir();
    expect(path.dirname(socketDirWithTmpdir(short))).toBe(short);
    isNewDirectoryOutside(socketDirWithTmpdir(long), long);
    expect(path.dirname(socketDirWithTmpdir(short))).toBe(short);
  });
});
