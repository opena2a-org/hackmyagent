/**
 * #588 — the ledger tells a file only the discovery walk could not open from
 * an input a reader of the run tried to read and could not.
 *
 * The walk opens and closes every file it lists, also the ones no check and
 * no analyzer reads. Such a file is counted and named like any lost input.
 * `check <dir>` withholds its risk level when every input the run tried to
 * read was unread, and reads `lostOnlyToDiscoveryWalk` so a file nothing
 * reads does not count toward that.
 *
 * Records that name one file under two spellings are merged into one lost
 * input. The answer is given over every record merged into it, so a reader
 * that failed on the file under another name (a link to it, another letter
 * case) keeps it an input the run tried to read.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { CoverageLedger } from '../../src/hardening/coverage-ledger';
import { tempDir } from '../helpers/temp-dir';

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

describe('one file recorded under two names', () => {
  /** A real tree: `sub/data.bin`, and `mcp.json`, a link to it at the top level. */
  function linkedTree(): { root: string; file: string; link: string } {
    const root = tempDir('hma-588-two-names-');
    const file = path.join(root, 'sub', 'data.bin');
    fs.mkdirSync(path.dirname(file));
    fs.writeFileSync(file, 'x');
    const link = path.join(root, 'mcp.json');
    fs.symlinkSync(path.join('sub', 'data.bin'), link);
    return { root, file, link };
  }
  /** Whether the fixture volume treats `Data.bin` and `data.bin` as one name. */
  function foldsCase(root: string): boolean {
    fs.writeFileSync(path.join(root, 'Probe'), 'x');
    return fs.existsSync(path.join(root, 'probe'));
  }

  it.each([
    ['the walk first', true],
    ['the check first', false],
  ])('a check that failed on a link to a file the walk could not open: one record, not the walk\'s alone (%s)', async (_order, walkFirst) => {
    const { root, file, link } = linkedTree();
    const ledger = new CoverageLedger(root);
    const check = () => ledger.run('checkMcpConfig', async () => { ledger.noteReadFailure(link, 'EACCES'); });
    if (!walkFirst) await check();
    ledger.noteDiscoveredUnopenable(file, 'EACCES');
    if (walkFirst) await check();
    // One file, named as the disk names it.
    expect(ledger.unreadableInputs).toEqual({ count: 1, codes: { EACCES: 1 }, directories: 0 });
    expect(ledger.unreadablePaths()).toEqual([{ path: file, code: 'EACCES', kind: 'file' }]);
    expect(ledger.lostOnlyToDiscoveryWalk(file, 'file')).toBe(false);
    expect(ledger.lostInputReaders(file, 'file')).toEqual({ succeeded: 0, failedChecks: 1, failedOutsideChecks: true });
    expect(ledger.unreadInputs()).toEqual([{
      path: file, code: 'EACCES', kind: 'file', walkOnly: false,
      readers: { succeeded: 0, failedChecks: 1, failedOutsideChecks: true },
    }]);
  });

  it('a reader outside any check that failed on the link keeps the file an input the run tried to read', () => {
    const { root, file, link } = linkedTree();
    const ledger = new CoverageLedger(root);
    ledger.noteDiscoveredUnopenable(file, 'EACCES');
    ledger.noteReadFailure(link, 'EACCES');
    expect(ledger.unreadableInputs.count).toBe(1);
    expect(ledger.lostOnlyToDiscoveryWalk(file, 'file')).toBe(false);
  });

  it('a check that failed on the file under another letter case is merged where the volume folds case', async () => {
    const root = tempDir('hma-588-two-cases-');
    const file = path.join(root, 'Data.bin');
    fs.writeFileSync(file, 'x');
    const typed = path.join(root, 'data.bin');
    const ledger = new CoverageLedger(root);
    ledger.noteDiscoveredUnopenable(file, 'EACCES');
    await ledger.run('checkMcpConfig', async () => { ledger.noteReadFailure(typed, 'EACCES'); });
    // One file where the volume folds case: the check tried to read it. Two
    // names of two files where it does not: the walk's record is its own.
    const oneFile = foldsCase(root);
    expect(ledger.unreadableInputs.count).toBe(oneFile ? 1 : 2);
    expect(ledger.lostOnlyToDiscoveryWalk(file, 'file')).toBe(!oneFile);
  });

  it('CONTROL: a link the walk\'s file does not sit behind leaves the walk\'s record its own', async () => {
    const { root, file } = linkedTree();
    const other = path.join(root, 'other.json');
    fs.writeFileSync(other, '{}');
    const ledger = new CoverageLedger(root);
    ledger.noteDiscoveredUnopenable(file, 'EACCES');
    await ledger.run('checkMcpConfig', async () => { ledger.noteReadFailure(other, 'EACCES'); });
    expect(ledger.unreadableInputs.count).toBe(2);
    expect(ledger.lostOnlyToDiscoveryWalk(file, 'file')).toBe(true);
    expect(ledger.lostOnlyToDiscoveryWalk(other, 'file')).toBe(false);
    expect(ledger.unreadInputs().map((u) => [path.basename(u.path), u.walkOnly])).toEqual([['other.json', false], ['data.bin', true]]);
  });
});
