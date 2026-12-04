/**
 * #886: two processes that rotate one integrity event log at the same time
 * keep the rotated segment.
 *
 * An append reads the end of the live log and, when its line would take the
 * log past the cap, moves the log to `<log>.1`. The append lock keeps two
 * processes from doing that at once, but an append runs without it when the
 * lock cannot be taken, and loses it when another process removes it as
 * stale. Two processes could then both read the same full log. The first
 * moved it to `<log>.1` and started a new log with its one event; the second,
 * still holding the size it had read, moved that one-event log over
 * `<log>.1`, and the full segment was gone.
 *
 * The rotation now looks at the live path again just before it moves or
 * removes anything, and leaves a file that is not the one it read.
 *
 * The second process here is a second EventChain on the same path. The first
 * one acts from a hook that runs right after the second has read the size of
 * the live log, which is the point where the two interleaved.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import { appendFileSync, existsSync, readFileSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tempDir } from '../helpers/temp-dir';
import { EventChain, sha256, type TamperEvent } from '../../src/nanomind-core/security/integrity-verifier';

const fsHooks = vi.hoisted(() => ({
  /** Called before every openSync; may throw to make the open fail. */
  beforeOpen: null as ((path: string) => void) | null,
  /** Called after every fstatSync, which the log uses only to read its tail. */
  afterFstat: null as (() => void) | null,
}));

// Pass-through wrappers of fs.openSync and fs.fstatSync, so a test can make
// the lock file impossible to create and can let another process act between
// an append's read of the log and its rotation.
vi.mock('node:fs', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:fs')>();
  return {
    ...actual,
    openSync: (...args: Parameters<typeof actual.openSync>) => {
      fsHooks.beforeOpen?.(String(args[0]));
      return actual.openSync(...args);
    },
    fstatSync: (...args: unknown[]) => {
      const stat = (actual.fstatSync as (...a: unknown[]) => unknown)(...args);
      fsHooks.afterFstat?.();
      return stat;
    },
  };
});

const GENESIS = '0'.repeat(64);
const VALID = { valid: true, brokenAt: -1 };

function writeChain(path: string, count: number): void {
  let prevHash = GENESIS;
  const lines: string[] = [];
  for (let seq = 0; seq < count; seq++) {
    const line = JSON.stringify({ seq, timestamp: '2026-01-01T00:00:00.000Z', eventType: 'check_pass', detail: 'All 4 checks passed (1.00ms)', prevHash });
    lines.push(line);
    prevHash = sha256(line);
  }
  writeFileSync(path, lines.join('\n') + '\n');
}

function linesOf(path: string): string[] {
  return readFileSync(path, 'utf-8').trimEnd().split('\n');
}

/** A process that could not take the lock adds one event, linked to the last line. */
function appendWithoutLock(path: string, detail: string): TamperEvent {
  const lines = linesOf(path);
  const prev = JSON.parse(lines[lines.length - 1]) as TamperEvent;
  const event: TamperEvent = { seq: prev.seq + 1, timestamp: '2026-01-01T00:00:01.000Z', eventType: 'check_pass', detail, prevHash: sha256(JSON.stringify(prev)) };
  appendFileSync(path, JSON.stringify(event) + '\n');
  return event;
}

/** A log of 25 events in a new directory. */
function fullLog(): { path: string; size: number; content: string } {
  const path = join(tempDir('hma-event-log-concurrent-rotation-'), 'events.jsonl');
  writeChain(path, 25);
  return { path, size: statSync(path).size, content: readFileSync(path, 'utf-8') };
}

afterEach(() => {
  fsHooks.beforeOpen = null;
  fsHooks.afterFstat = null;
});

/**
 * The two ways two appends come to run at the same time. `beforeAppends`
 * runs once the path is known; `whenFirstActs` runs in the second process's
 * append, just before the first process appends.
 */
const WITHOUT_EXCLUSION = [
  {
    how: 'neither process can create the lock file',
    beforeAppends: (chain: EventChain) => {
      fsHooks.beforeOpen = (opened) => {
        if (opened === chain.lockPath) throw Object.assign(new Error('EACCES: test-made failure'), { code: 'EACCES' });
      };
    },
    whenFirstActs: (_chain: EventChain) => {},
  },
  {
    how: 'the lock of the second process is removed as stale while it runs',
    beforeAppends: (_chain: EventChain) => {},
    whenFirstActs: (chain: EventChain) => unlinkSync(chain.lockPath),
  },
];

describe.each(WITHOUT_EXCLUSION)('#886 a rotation by a process that read the log before another rotated it ($how)', ({ beforeAppends, whenFirstActs }) => {
  it('does not shrink <log>.1: the full segment stays and both events are in the live log', () => {
    const { path, size, content } = fullLog();
    const first = new EventChain(path, { maxBytes: size });
    const second = new EventChain(path, { maxBytes: size });
    beforeAppends(second);

    // The second process has read the size of the full log. Before it
    // rotates, the first process rotates the log and starts a new one.
    let firstEvent: TamperEvent | undefined;
    fsHooks.afterFstat = () => {
      fsHooks.afterFstat = null;
      whenFirstActs(second);
      firstEvent = first.append('check_pass', 'first process');
      expect(readFileSync(first.rotatedPath, 'utf-8')).toBe(content);
      expect(linesOf(path)).toEqual([JSON.stringify(firstEvent)]);
    };
    const secondEvent = second.append('check_pass', 'second process');

    expect(firstEvent).toMatchObject({ seq: 0, prevHash: GENESIS, detail: 'first process' });
    // The rotated segment is the 25 events, byte for byte, and not the
    // one-event log the first process started.
    expect(statSync(second.rotatedPath).size).toBe(size);
    expect(readFileSync(second.rotatedPath, 'utf-8')).toBe(content);
    expect(new EventChain(second.rotatedPath).verify()).toEqual(VALID);
    // The second event follows the first in the new log.
    expect(secondEvent).toMatchObject({ seq: 1, prevHash: sha256(JSON.stringify(firstEvent)), detail: 'second process' });
    expect(second.readAll()).toEqual([firstEvent, secondEvent]);
    expect(second.verify()).toEqual(VALID);
    expect(existsSync(second.lockPath)).toBe(false);
  });

  it('does not remove the log another process started in place of one past twice the cap', () => {
    const { path, size } = fullLog();
    // The log is past 2 x maxBytes, which a rotation removes instead of keeping.
    const maxBytes = Math.floor(size / 3);
    const first = new EventChain(path, { maxBytes });
    const second = new EventChain(path, { maxBytes });
    beforeAppends(second);

    let firstEvent: TamperEvent | undefined;
    fsHooks.afterFstat = () => {
      fsHooks.afterFstat = null;
      whenFirstActs(second);
      firstEvent = first.append('check_pass', 'first process');
      expect(linesOf(path)).toEqual([JSON.stringify(firstEvent)]);
    };
    const secondEvent = second.append('check_pass', 'second process');

    expect(firstEvent).toMatchObject({ seq: 0, prevHash: GENESIS, detail: 'first process' });
    expect(secondEvent).toMatchObject({ seq: 1, prevHash: sha256(JSON.stringify(firstEvent)), detail: 'second process' });
    expect(second.readAll()).toEqual([firstEvent, secondEvent]);
    expect(second.verify()).toEqual(VALID);
    expect(existsSync(second.rotatedPath)).toBe(false);
    expect(existsSync(second.lockPath)).toBe(false);
  });
});

describe('#886 a live log that another process writes during a rotation', () => {
  it('is read again and rotated whole when it grew after it was read', () => {
    const { path, size, content } = fullLog();
    const chain = new EventChain(path, { maxBytes: size });

    let other: TamperEvent | undefined;
    fsHooks.afterFstat = () => {
      fsHooks.afterFstat = null;
      other = appendWithoutLock(path, 'another process');
    };
    const event = chain.append('check_pass', 'after the other one');

    // The segment holds the 25 events and the one written meanwhile; the
    // new log starts with this append's event.
    expect(readFileSync(chain.rotatedPath, 'utf-8')).toBe(content + JSON.stringify(other) + '\n');
    expect(new EventChain(chain.rotatedPath).verify()).toEqual(VALID);
    expect(event).toMatchObject({ seq: 0, prevHash: GENESIS });
    expect(chain.readAll()).toEqual([event]);
  });

  it('is appended to after three reads when it changed each time, and the next append rotates it', () => {
    const { path, size, content } = fullLog();
    const chain = new EventChain(path, { maxBytes: size });

    // Every time the log is read, another process adds an event to it.
    const others: TamperEvent[] = [];
    fsHooks.afterFstat = () => {
      others.push(appendWithoutLock(path, `another process ${others.length}`));
    };
    const event = chain.append('check_pass', 'among the others');

    expect(others).toHaveLength(3);
    // Nothing was moved and nothing is lost: the 25 events, the three
    // written meanwhile and this append's event are all in the live log.
    expect(existsSync(chain.rotatedPath)).toBe(false);
    const written = content + others.map((e) => JSON.stringify(e) + '\n').join('') + JSON.stringify(event) + '\n';
    expect(readFileSync(path, 'utf-8')).toBe(written);
    expect(event.detail).toBe('among the others');
    // It is linked to the last event it read, the second of the three.
    expect(event).toMatchObject({ seq: others[1].seq + 1, prevHash: sha256(JSON.stringify(others[1])) });

    // With no other writer, the next append moves all of it to <log>.1.
    fsHooks.afterFstat = null;
    const next = chain.append('check_pass', 'alone again');
    expect(readFileSync(chain.rotatedPath, 'utf-8')).toBe(written);
    expect(next).toMatchObject({ seq: 0, prevHash: GENESIS });
    expect(chain.readAll()).toEqual([next]);
  });

  it('stays within twice the cap when it changed at each of the three reads: it is started anew', () => {
    const { path, size } = fullLog();
    // Already past 2 x maxBytes, and another process adds to it at every read.
    const maxBytes = Math.floor(size / 3);
    const chain = new EventChain(path, { maxBytes });

    let others = 0;
    fsHooks.afterFstat = () => {
      appendWithoutLock(path, `another process ${others++}`);
    };
    const event = chain.append('check_pass', 'among the others');

    expect(others).toBe(3);
    expect(event).toMatchObject({ seq: 0, prevHash: GENESIS, detail: 'among the others' });
    expect(chain.readAll()).toEqual([event]);
    expect(statSync(path).size).toBeLessThanOrEqual(maxBytes * 2);
    expect(existsSync(chain.rotatedPath)).toBe(false);
  });
});
