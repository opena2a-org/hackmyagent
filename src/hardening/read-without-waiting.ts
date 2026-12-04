/**
 * `readFileSync` that never waits for a writer.
 *
 * `fs.readFileSync(path)` opens with a plain `O_RDONLY`, and `open(2)` on a
 * FIFO with no writer blocks the event loop until one appears: a named pipe
 * at a governance-file name or at a path a finding cites held `secure` and
 * `secure --benchmark` forever. This opens the same path with `O_NONBLOCK`
 * and reads through the descriptor, the synchronous twin of the tracked
 * `readFile` in `tracked-fs.ts`:
 *
 * - every path is still opened and read; no name, path, size or file type is
 *   filtered out;
 * - on a regular file `O_NONBLOCK` has no effect on `read(2)`, so the bytes
 *   and the encoding are those `fs.readFileSync` returns;
 * - a path that cannot be opened throws from the same `open` call, with the
 *   same errno and path; a directory still throws `EISDIR` from the read;
 * - a FIFO with no writer reads as empty, which is its content; one whose
 *   writer has nothing ready throws `EAGAIN`, which each caller handles as it
 *   handles any other read that failed.
 *
 * The sync helper does not attribute: the sync reads that use it are
 * deliberately raw (see the note at the end of `tracked-fs.ts`).
 */

import { closeSync, constants, openSync, readFileSync, type PathLike } from 'fs';
import { noteRead, noteReadFailure } from './coverage-ledger';

const O_NONBLOCK = constants.O_NONBLOCK ?? 0;

/** The shape of the tracked namespace (`tracked-fs.ts`), which is typed as `fs/promises`. */
type Namespace = typeof import('fs/promises');

export function readFileSyncWithoutWaiting(filePath: PathLike, encoding: BufferEncoding): string;
export function readFileSyncWithoutWaiting(filePath: PathLike): Buffer;
export function readFileSyncWithoutWaiting(filePath: PathLike, encoding?: BufferEncoding): string | Buffer {
  const fd = openSync(filePath, constants.O_RDONLY | O_NONBLOCK);
  try {
    return encoding === undefined ? readFileSync(fd) : readFileSync(fd, encoding);
  } finally {
    closeSync(fd);
  }
}

/**
 * The tracked namespace with a `readFile` that never waits for a writer.
 *
 * The tracked `readFile` (`tracked-fs.ts`, which is left as it is) opens its
 * path with a plain `O_RDONLY`. Here the path is first opened through the
 * tracked (and so confined) `open`, with `O_NONBLOCK`, and the handle is
 * asked what it is. A regular file, a directory and a path that does not open
 * are handed to the tracked `readFile` unchanged, so their bytes, errors,
 * attribution and link confinement are exactly as before. Only a FIFO, a
 * socket or a device is read differently: through that handle. Its read
 * is attributed on the same ledger channels the tracked `readFile` reports
 * to: a read on success, an unread input on failure (`EAGAIN` from a FIFO
 * whose writer has nothing ready; an unopenable socket).
 */
export function withoutWaiting<T extends Namespace>(tracked: T): T {
  // The confined `open` this `readFile` uses, taken once. Its open is part of
  // the read, as `fs.readFile`'s own open is, not a separate call on the
  // namespace that a caller made.
  const confinedOpen = tracked.open.bind(tracked) as T['open'];
  const readFile = async (...args: unknown[]): Promise<unknown> => {
    const [target, options] = args;
    const trackedRead = tracked.readFile as unknown as (...a: unknown[]) => Promise<unknown>;
    const flag = options !== null && typeof options === 'object' ? (options as { flag?: unknown }).flag : undefined;
    if (typeof target !== 'string' || (flag !== undefined && flag !== 'r')) return trackedRead(...args);
    let handle: Awaited<ReturnType<Namespace['open']>> | undefined;
    try {
      // Confined exactly as the tracked `readFile` is (`open` is on the same
      // link-following list), and with `O_NONBLOCK`, so a FIFO cannot hold it.
      handle = await confinedOpen(target, constants.O_RDONLY | O_NONBLOCK);
    } catch {
      // Whatever kept it from opening, the tracked `readFile` meets the same
      // obstruction and reports it as it always has.
      return trackedRead(...args);
    }
    try {
      const st = await handle.stat();
      if (st.isFile() || st.isDirectory()) {
        await handle.close();
        handle = undefined;
        return await trackedRead(...args);
      }
      let readOptions = options;
      if (flag !== undefined) {
        const { flag: _flag, ...rest } = options as Record<string, unknown>;
        readOptions = rest;
      }
      try {
        const content = await (handle.readFile as unknown as (o: unknown) => Promise<unknown>).call(handle, readOptions);
        noteRead(target);
        return content;
      } catch (err) {
        const e = err as NodeJS.ErrnoException;
        noteReadFailure(typeof e?.path === 'string' && e.path.length > 0 ? e.path : target, e?.code);
        throw err;
      }
    } finally {
      await handle?.close();
    }
  };
  // Every other member is looked up on the tracked namespace at call time, so
  // the namespace stays the one object every read goes through.
  return new Proxy(tracked, {
    get(target, prop, receiver) {
      if (prop === 'readFile') return readFile;
      return Reflect.get(target, prop, receiver);
    },
  });
}
