/**
 * #588 — the ledger tells a file only the discovery walk could not open from
 * an input a reader of the run tried to read and could not.
 *
 * The walk opens and closes every file it lists, also the ones no check and
 * no analyzer reads. Such a file is counted and named like any lost input.
 * `check <dir>` withholds its risk level when every input the run tried to
 * read was unread, and reads `lostOnlyToDiscoveryWalk` so a file nothing
 * reads does not count toward that.
 */
import { describe, it, expect } from 'vitest';
import * as path from 'node:path';
import { CoverageLedger } from '../../src/hardening/coverage-ledger';

const TARGET = path.join(path.sep, 'tmp', 'hma-discovery-walk-target');
const inside = (p: string) => path.join(TARGET, p);

describe('CoverageLedger.lostOnlyToDiscoveryWalk', () => {
  it('a file only the walk failed to open is counted once, and is the walk\'s alone', () => {
    const ledger = new CoverageLedger(TARGET);
    const file = inside('sub/data.bin');
    ledger.noteDiscoveredUnopenable(file, 'EACCES');
    ledger.noteDiscoveredUnopenable(file, 'EACCES');
    expect(ledger.unreadablePaths()).toEqual([{ path: file, code: 'EACCES', kind: 'file' }]);
    expect(ledger.unreadableInputs).toEqual({ count: 1, codes: { EACCES: 1 }, directories: 0 });
    expect(ledger.lostInputReaders(file, 'file')).toEqual({ succeeded: 0, failedChecks: 0, failedOutsideChecks: true });
    expect(ledger.lostOnlyToDiscoveryWalk(file, 'file')).toBe(true);
  });

  it('CONTROL: a failed read outside any check is an input the run tried to read', () => {
    const ledger = new CoverageLedger(TARGET);
    const file = inside('src/greet.js');
    ledger.noteReadFailure(file, 'EACCES');
    expect(ledger.unreadableInputs.count).toBe(1);
    expect(ledger.lostOnlyToDiscoveryWalk(file, 'file')).toBe(false);
  });

  it.each([
    ['the walk first', true],
    ['the reader first', false],
  ])('a file the walk and an analyzer both failed on is not the walk\'s alone (%s)', (_order, walkFirst) => {
    const ledger = new CoverageLedger(TARGET);
    const file = inside('docs/notes.md');
    if (walkFirst) ledger.noteDiscoveredUnopenable(file, 'EACCES');
    ledger.noteReadFailure(file, 'EACCES');
    if (!walkFirst) ledger.noteDiscoveredUnopenable(file, 'EACCES');
    expect(ledger.unreadableInputs).toEqual({ count: 1, codes: { EACCES: 1 }, directories: 0 });
    expect(ledger.lostOnlyToDiscoveryWalk(file, 'file')).toBe(false);
  });

  it('a file the walk and a check both failed on is not the walk\'s alone', async () => {
    const ledger = new CoverageLedger(TARGET);
    const file = inside('credentials.txt');
    ledger.noteDiscoveredUnopenable(file, 'EACCES');
    await ledger.run('checkCredentialExposure', async () => { ledger.noteReadFailure(file, 'EACCES'); });
    expect(ledger.unreadableInputs.count).toBe(1);
    expect(ledger.lostInputReaders(file, 'file')).toEqual({ succeeded: 0, failedChecks: 1, failedOutsideChecks: true });
    expect(ledger.lostOnlyToDiscoveryWalk(file, 'file')).toBe(false);
  });

  it('the walk\'s record stands inside a check frame too, under the walk\'s name', async () => {
    const ledger = new CoverageLedger(TARGET);
    const file = inside('sub/blob');
    await ledger.run('checkCredentialExposure', async () => { ledger.noteDiscoveredUnopenable(file, 'EACCES'); });
    expect(ledger.unreadableInputs.count).toBe(1);
    expect(ledger.lostInputReaders(file, 'file')).toEqual({ succeeded: 0, failedChecks: 0, failedOutsideChecks: true });
    expect(ledger.lostOnlyToDiscoveryWalk(file, 'file')).toBe(true);
  });

  it('an errno that means nothing is there is not a lost input, from the walk as from a reader', () => {
    const ledger = new CoverageLedger(TARGET);
    const file = inside('gone.bin');
    ledger.noteDiscoveredUnopenable(file, 'ENOENT');
    expect(ledger.unreadableInputs.count).toBe(0);
    expect(ledger.lostOnlyToDiscoveryWalk(file, 'file')).toBe(false);
  });

  it('a directory that could not be listed, and a path with no record, are never the walk\'s alone', () => {
    const ledger = new CoverageLedger(TARGET);
    const dir = inside('locked');
    ledger.noteListFailure(dir, 'EACCES');
    expect(ledger.unreadableInputs).toEqual({ count: 1, codes: { EACCES: 1 }, directories: 1 });
    expect(ledger.lostOnlyToDiscoveryWalk(dir, 'directory')).toBe(false);
    expect(ledger.lostOnlyToDiscoveryWalk(inside('never-seen.bin'), 'file')).toBe(false);
  });
});
