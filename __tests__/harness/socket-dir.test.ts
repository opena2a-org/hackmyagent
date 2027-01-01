/**
 * `socketDir` (__tests__/helpers/temp-dir.ts) is where a test puts a Unix
 * socket. A socket's path has to fit `sun_path` (104 bytes on macOS, 108 on
 * Linux), and the temporary directory TMPDIR names can be the only one a host
 * lets a test write to. So the directory is under TMPDIR whenever the path of
 * `daemon.sock` inside it is at most SOCKET_PATH_MAX_BYTES bytes, and under
 * `/tmp` only when it would be longer.
 *
 * Every case here sets TMPDIR itself, so each asserts the same on every host.
 */
import { describe, expect, it } from 'vitest';
import { existsSync, mkdirSync, statSync } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { SOCKET_NAME, SOCKET_PATH_MAX_BYTES, socketDir, tempDir } from '../helpers/temp-dir';

const PREFIX = 'hma-socket-dir-';
/** The socket's path under a TMPDIR, minus the TMPDIR itself. */
const SUFFIX = path.join('/', `${PREFIX}XXXXXX`, SOCKET_NAME);
const socketPathBytes = (tmp: string): number => Buffer.byteLength(tmp + SUFFIX);

/** `socketDir(PREFIX)` as a process whose TMPDIR is `tmp` gets it. */
function socketDirWithTmpdir(tmp: string): string {
  const saved = process.env.TMPDIR;
  process.env.TMPDIR = tmp;
  try {
    expect(os.tmpdir()).toBe(tmp);
    return socketDir(PREFIX);
  } finally {
    if (saved === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = saved;
  }
}

/**
 * A directory short enough to stand in for a short TMPDIR, with `room` bytes
 * to spare below the limit. It is under this host's own TMPDIR when that is
 * short enough; a host whose TMPDIR is already long has no short directory
 * but one under `/tmp`.
 */
function shortRoot(room = 0): string {
  const fits = (parent: string): boolean => socketPathBytes(path.join(parent, 's-XXXXXX')) + room <= SOCKET_PATH_MAX_BYTES;
  const root = tempDir('s-', fits(os.tmpdir()) ? os.tmpdir() : '/tmp');
  expect(socketPathBytes(root) + room).toBeLessThanOrEqual(SOCKET_PATH_MAX_BYTES);
  return root;
}

/** A TMPDIR whose socket path is exactly `bytes` long; `pad` is the padding character. */
function tmpdirForSocketPathOf(bytes: number, pad = 'x'): string {
  // Room for the separator and at least two bytes of padding at the limit.
  const root = shortRoot(3);
  const padBytes = bytes - socketPathBytes(root) - 1;
  const padCharBytes = Buffer.byteLength(pad);
  const dir = path.join(root, pad.repeat(Math.floor(padBytes / padCharBytes)) + 'x'.repeat(padBytes % padCharBytes));
  mkdirSync(dir);
  expect(socketPathBytes(dir)).toBe(bytes);
  return dir;
}

function isNewDirectoryUnder(dir: string, parent: string): void {
  expect(path.dirname(dir)).toBe(parent);
  expect(path.basename(dir)).toMatch(new RegExp(`^${PREFIX}[A-Za-z0-9]{6}$`));
  expect(statSync(dir).isDirectory()).toBe(true);
}

describe('socketDir', () => {
  const fromEarlierTest: string[] = [];

  it('answers a directory under TMPDIR when TMPDIR is short', () => {
    const tmp = shortRoot();
    const dir = socketDirWithTmpdir(tmp);
    isNewDirectoryUnder(dir, tmp);
    expect(Buffer.byteLength(path.join(dir, SOCKET_NAME))).toBeLessThanOrEqual(SOCKET_PATH_MAX_BYTES);
    fromEarlierTest.push(dir);
  });

  it('answers a directory under /tmp when TMPDIR is so long that the socket path passes the limit', () => {
    const tmp = tempDir(`hma-socket-dir-long-${'x'.repeat(80)}-`);
    expect(socketPathBytes(tmp)).toBeGreaterThan(SOCKET_PATH_MAX_BYTES);
    const dir = socketDirWithTmpdir(tmp);
    isNewDirectoryUnder(dir, '/tmp');
    expect(Buffer.byteLength(path.join(dir, SOCKET_NAME))).toBeLessThanOrEqual(SOCKET_PATH_MAX_BYTES);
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

  it('moves to /tmp when the socket path is one byte over the limit', () => {
    const tmp = tmpdirForSocketPathOf(SOCKET_PATH_MAX_BYTES + 1);
    isNewDirectoryUnder(socketDirWithTmpdir(tmp), '/tmp');
  });

  // sun_path is a byte limit: with two-byte padding the path is over it in
  // bytes and under it in characters.
  it('counts bytes, not characters', () => {
    const tmp = tmpdirForSocketPathOf(SOCKET_PATH_MAX_BYTES + 2, 'é');
    expect((tmp + SUFFIX).length).toBeLessThanOrEqual(SOCKET_PATH_MAX_BYTES);
    isNewDirectoryUnder(socketDirWithTmpdir(tmp), '/tmp');
  });

  it('reads TMPDIR at each call', () => {
    const short = shortRoot();
    const long = tempDir(`hma-socket-dir-long-${'x'.repeat(80)}-`);
    expect(path.dirname(socketDirWithTmpdir(short))).toBe(short);
    expect(path.dirname(socketDirWithTmpdir(long))).toBe('/tmp');
    expect(path.dirname(socketDirWithTmpdir(short))).toBe(short);
  });
});
