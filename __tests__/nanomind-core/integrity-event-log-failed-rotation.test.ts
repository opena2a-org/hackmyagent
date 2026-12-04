/**
 * The integrity event log stays bounded when its rotation keeps failing, and
 * the newest event is always the one that is kept.
 *
 * A rotation fails when `<log>.1` cannot be replaced (it is a directory that
 * holds a file) or the log's directory is not writable. Each append then
 * added to the live log, which grew without limit and printed nothing. The
 * rule now: the live log may grow to 2 x maxBytes; the append that would pass
 * that empties it and writes its event as the first of a new chain, and the
 * first failed rotation of a process says so on stderr, once.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import { mkdirSync, writeFileSync, readFileSync, statSync, readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { tempDir } from '../helpers/temp-dir';
import { EventChain, sha256, type TamperEvent } from '../../src/nanomind-core/security/integrity-verifier';

type Verifier = typeof import('../../src/nanomind-core/security/integrity-verifier');

/** Each hook, while set, runs in place of the real call it names. */
const fsHooks = vi.hoisted(() => ({
  /** Called before every openSync; may throw to make the open fail. */
  beforeOpen: null as ((path: string, flags: unknown) => void) | null,
  /** Called before every appendFileSync; may throw to make the write fail. */
  beforeAppend: null as ((path: string) => void) | null,
}));

// Pass-through wrappers of fs.openSync and fs.appendFileSync, so a test can
// see what is on disk at the moment the log is emptied, and can make the
// emptying or the write fail without depending on file modes (which a
// privileged user is not bound by).
vi.mock('node:fs', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:fs')>();
  return {
    ...actual,
    openSync: (...args: Parameters<typeof actual.openSync>) => {
      fsHooks.beforeOpen?.(String(args[0]), args[1]);
      return actual.openSync(...args);
    },
    appendFileSync: (...args: Parameters<typeof actual.appendFileSync>) => {
      fsHooks.beforeAppend?.(String(args[0]));
      return actual.appendFileSync(...args);
    },
  };
});

const GENESIS = '0'.repeat(64);
const VALID = { valid: true, brokenAt: -1 };

function writeChain(path: string, count: number): TamperEvent {
  let prevHash = GENESIS;
  let last: TamperEvent | null = null;
  const lines: string[] = [];
  for (let seq = 0; seq < count; seq++) {
    last = { seq, timestamp: '2026-01-01T00:00:00.000Z', eventType: 'check_pass', detail: 'All 4 checks passed (1.00ms)', prevHash };
    const line = JSON.stringify(last);
    lines.push(line);
    prevHash = sha256(line);
  }
  writeFileSync(path, lines.join('\n') + '\n');
  return last as TamperEvent;
}

function errno(code: string, path: string): NodeJS.ErrnoException {
  return Object.assign(new Error(`${code}: test-made failure, open '${path}'`), { code });
}

/**
 * A prepared log of 25 events, a cap equal to its size (so the next line
 * crosses it), and a rotation that cannot succeed: `<log>.1` is a directory
 * that holds one file, which rename() cannot replace.
 */
function prepare(chainClass: typeof EventChain = EventChain) {
  const dir = tempDir('hma-event-log-failed-rotation-');
  const path = join(dir, 'events.jsonl');
  const before = writeChain(path, 25);
  const maxBytes = statSync(path).size;
  const chain = new chainClass(path, { maxBytes });
  mkdirSync(chain.rotatedPath);
  writeFileSync(join(chain.rotatedPath, 'keep'), 'x');
  return { dir, path, before, maxBytes, chain };
}

/** Collects what is written to stderr until the test ends. */
function captureStderr(): string[] {
  const written: string[] = [];
  vi.spyOn(process.stderr, 'write').mockImplementation(((chunk: string | Uint8Array) => {
    written.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf-8'));
    return true;
  }) as typeof process.stderr.write);
  return written;
}

/**
 * 200 appends against a rotation that fails every time. Returns how many of
 * them started the live log anew.
 */
function appendTwoHundred({ path, maxBytes, chain }: ReturnType<typeof prepare>): number {
  let restarts = 0;
  for (let i = 0; i < 200; i++) {
    let event: TamperEvent | undefined;
    expect(() => { event = chain.append('check_pass', `run ${i}`); }).not.toThrow();

    expect(statSync(path).size).toBeLessThanOrEqual(maxBytes * 2);
    const live = chain.readAll();
    expect(live[live.length - 1]).toEqual(event);
    expect(event?.detail).toBe(`run ${i}`);
    expect(chain.verify()).toEqual(VALID);
    if (live.length === 1) restarts++;
  }
  expect(readdirSync(chain.rotatedPath)).toEqual(['keep']);
  return restarts;
}

afterEach(() => {
  fsHooks.beforeOpen = null;
  fsHooks.beforeAppend = null;
  vi.restoreAllMocks();
});

describe('integrity event log whose rotation fails', () => {
  it('stays within 2 x maxBytes over 200 appends, keeps each new event as the last one, and verifies after each', () => {
    captureStderr();
    const prepared = prepare();

    const restarts = appendTwoHundred(prepared);

    // Non-vacuity: the run crossed the bound, more than once.
    expect(restarts).toBeGreaterThan(1);
  });

  it('writes one stderr line in that whole run, naming the log, the rotated path and the byte count', async () => {
    // A fresh copy of the module: the line is written once per process, and
    // the copy the other tests share may have written it already.
    vi.resetModules();
    const fresh: Verifier = await import('../../src/nanomind-core/security/integrity-verifier');
    expect(fresh.EventChain).not.toBe(EventChain);
    const written = captureStderr();
    const prepared = prepare(fresh.EventChain);

    expect(appendTwoHundred(prepared)).toBeGreaterThan(1);

    expect(written).toHaveLength(1);
    const line = written[0];
    expect(line.endsWith('\n')).toBe(true);
    expect(line.indexOf('\n')).toBe(line.length - 1);
    expect(line).toContain(prepared.path);
    expect(line).toContain(prepared.chain.rotatedPath);
    expect(line).toContain(`${prepared.maxBytes * 2} bytes`);
    expect(line).toMatch(/oldest events are dropped/);

    // A second log in the same process, failing the same way, prints nothing more.
    const second = prepare(fresh.EventChain);
    second.chain.append('check_pass', 'another log, same process');
    expect(written).toHaveLength(1);
  });

  it('writes the line through the path escape, so a control character in the path cannot split it', async () => {
    vi.resetModules();
    const fresh: Verifier = await import('../../src/nanomind-core/security/integrity-verifier');
    const written = captureStderr();
    const dir = join(tempDir('hma-event-log-failed-rotation-'), 'a\nb');
    mkdirSync(dir);
    const path = join(dir, 'events.jsonl');
    writeChain(path, 25);
    const chain = new fresh.EventChain(path, { maxBytes: statSync(path).size });
    mkdirSync(chain.rotatedPath);
    writeFileSync(join(chain.rotatedPath, 'keep'), 'x');

    chain.append('check_pass', 'rotation failed');

    expect(written).toHaveLength(1);
    expect(written[0].indexOf('\n')).toBe(written[0].length - 1);
    expect(written[0]).toContain('a\\nb');
  });

  it('under 2 x maxBytes appends to the live log, linked to the previous event', () => {
    captureStderr();
    const { path, before, maxBytes, chain } = prepare();

    const first = chain.append('check_pass', 'rotation failed');
    const second = chain.append('check_pass', 'still failing');

    expect(first.seq).toBe(before.seq + 1);
    expect(first.prevHash).toBe(sha256(JSON.stringify(before)));
    expect(second.seq).toBe(before.seq + 2);
    expect(second.prevHash).toBe(sha256(JSON.stringify(first)));
    expect(statSync(path).size).toBeGreaterThan(maxBytes);
    expect(statSync(path).size).toBeLessThanOrEqual(maxBytes * 2);
    expect(chain.verify()).toEqual(VALID);
  });

  it('starts the live log anew exactly at the append that would pass 2 x maxBytes, with the genesis link', () => {
    captureStderr();
    const { path, maxBytes, chain } = prepare();

    for (let i = 0; ; i++) {
      const sizeBefore = statSync(path).size;
      const event = chain.append('check_pass', `run ${i}`);
      const lineBytes = Buffer.byteLength(JSON.stringify(event)) + 1;
      if (event.seq !== 0) {
        // Appended: the line fitted under the bound.
        expect(statSync(path).size).toBe(sizeBefore + lineBytes);
        expect(sizeBefore + lineBytes).toBeLessThanOrEqual(maxBytes * 2);
        continue;
      }
      // Restarted: the event alone is the log, and appending it would have
      // passed the bound. (The seq differs by digits only, so the appended
      // line would have been no shorter than this one.)
      expect(sizeBefore + lineBytes).toBeGreaterThan(maxBytes * 2);
      expect(event.prevHash).toBe(GENESIS);
      expect(readFileSync(path, 'utf-8')).toBe(JSON.stringify(event) + '\n');
      break;
    }
  });

  it('empties the live log while the append lock is held', () => {
    captureStderr();
    const { path, maxBytes, chain } = prepare();
    while (statSync(path).size + 400 <= maxBytes * 2) chain.append('check_pass', 'fill');
    const filler = 'x'.repeat(400);

    const lockHeldAtEmptying: boolean[] = [];
    fsHooks.beforeOpen = (opened, flags) => {
      if (opened === path && flags === 'w') lockHeldAtEmptying.push(existsSync(chain.lockPath));
    };
    const event = chain.append('check_pass', filler);

    expect(lockHeldAtEmptying).toEqual([true]);
    expect(event.seq).toBe(0);
    expect(existsSync(chain.lockPath)).toBe(false);
  });

  it('still writes the new event, linked to the previous one, when the live log cannot be emptied, and says so once', async () => {
    vi.resetModules();
    const fresh: Verifier = await import('../../src/nanomind-core/security/integrity-verifier');
    const written = captureStderr();
    const { path, maxBytes, chain } = prepare(fresh.EventChain);
    while (statSync(path).size + 400 <= maxBytes * 2) chain.append('check_pass', 'fill');
    const last = chain.getLastEvent() as TamperEvent;
    expect(written).toHaveLength(1);

    fsHooks.beforeOpen = (opened, flags) => {
      if (opened === path && flags === 'w') throw errno('EPERM', opened);
    };
    const event = chain.append('check_pass', 'x'.repeat(400));

    expect(event.seq).toBe(last.seq + 1);
    expect(event.prevHash).toBe(sha256(JSON.stringify(last)));
    expect(chain.getLastEvent()).toEqual(event);
    expect(chain.verify()).toEqual(VALID);
    expect(statSync(path).size).toBeGreaterThan(maxBytes * 2);
    // The second line of the process: the bound the first one announced did not hold here.
    expect(written).toHaveLength(2);
    expect(written[1].endsWith('\n')).toBe(true);
    expect(written[1].indexOf('\n')).toBe(written[1].length - 1);
    expect(written[1]).toContain(path);
    expect(written[1]).toContain('EPERM');
    expect(written[1]).toContain(`${maxBytes * 2} bytes`);

    // The log is now past 2 x maxBytes, which the next rotation removes
    // rather than renames; this directory allows that, so the bound is back.
    const next = chain.append('check_pass', 'y'.repeat(400));
    expect(next.seq).toBe(0);
    expect(chain.readAll()).toEqual([next]);
    expect(written).toHaveLength(2);
  });

  it('throws, and returns no event, when the live log can be neither emptied nor written', () => {
    captureStderr();
    const { path, maxBytes, chain } = prepare();
    while (statSync(path).size + 400 <= maxBytes * 2) chain.append('check_pass', 'fill');
    const contentBefore = readFileSync(path, 'utf-8');

    fsHooks.beforeOpen = (opened, flags) => {
      if (opened === path && flags === 'w') throw errno('EACCES', opened);
    };
    fsHooks.beforeAppend = (appended) => {
      if (appended === path) throw errno('EACCES', appended);
    };
    let returned: TamperEvent | undefined;
    expect(() => { returned = chain.append('check_pass', 'x'.repeat(400)); }).toThrow(/EACCES/);

    expect(returned).toBeUndefined();
    expect(readFileSync(path, 'utf-8')).toBe(contentBefore);
    // The lock is released, so the next append does not wait for it.
    expect(existsSync(chain.lockPath)).toBe(false);
  });

  it('throws, and returns no event, when the live log was emptied and the write then fails', () => {
    captureStderr();
    const { path, maxBytes, chain } = prepare();
    while (statSync(path).size + 400 <= maxBytes * 2) chain.append('check_pass', 'fill');

    fsHooks.beforeAppend = (appended) => {
      if (appended === path) throw errno('ENOSPC', appended);
    };
    let returned: TamperEvent | undefined;
    expect(() => { returned = chain.append('check_pass', 'x'.repeat(400)); }).toThrow(/ENOSPC/);
    expect(returned).toBeUndefined();
    expect(existsSync(chain.lockPath)).toBe(false);

    // Once the write works again the log is a valid chain that starts with the new event.
    fsHooks.beforeAppend = null;
    const event = chain.append('check_pass', 'after the failure');
    expect(event.seq).toBe(0);
    expect(chain.readAll()).toEqual([event]);
    expect(chain.verify()).toEqual(VALID);
  });
});

describe('EventChain doc comments', () => {
  const source = readFileSync(join(__dirname, '../../src/nanomind-core/security/integrity-verifier.ts'), 'utf-8');

  /** The text of the doc comment that ends just above the line starting with `marker`. */
  function docCommentAbove(marker: string): string {
    const lines = source.split('\n');
    const at = lines.findIndex(l => l.trimStart().startsWith(marker));
    expect(at).toBeGreaterThan(0);
    let start = at - 1;
    while (start > 0 && !lines[start].trimStart().startsWith('/**')) start--;
    return lines.slice(start, at).map(l => l.replace(/^\s*(\/\*\*|\*\/|\*)\s?/, '')).join(' ');
  }

  it('the class comment states the rule for a failed rotation', () => {
    const comment = docCommentAbove('export class EventChain');
    expect(comment).toMatch(/rotation fails/);
    expect(comment).toMatch(/2 x maxBytes/);
    expect(comment).toMatch(/oldest/);
    expect(comment).toMatch(/stderr/);
  });

  it('the rotate() comment states what the caller does when it returns false', () => {
    const comment = docCommentAbove('private rotate(');
    expect(comment).toMatch(/returns false/);
    expect(comment).toMatch(/2 x maxBytes/);
    expect(comment).toMatch(/once per process/);
  });
});
