/**
 * #588 — `check <dir>` and `secure <dir>` carry one unread-input record.
 *
 * 0.33.0 recorded, on `check <local path>`, the inputs the semantic pass
 * attempted, and its notes listed two shapes as open under #588: a file
 * outside the set that pass compiles, and a directory the run could not
 * list. A local directory target has run the checks `secure` runs since #740,
 * so the record is the scanner's own on both commands. These cells hold the
 * two commands to the same record, the same named path and the same exit
 * code on each shape, and to an empty record once the mode is restored.
 *
 * The figures here are the ones the #588 release entry prints;
 * `__tests__/repo/588-check-unread-record-release-record.test.ts` reads the
 * entry for them.
 *
 * `chmod 000` does not deny a process running as root. Each fixture proves
 * the denial before anything is scanned, and the case FAILS when it cannot
 * get it: a case that passed or stood aside there would report on a tree
 * with nothing unread in it.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFreshIfPresent, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFreshIfPresent);

const EXIT_PASS = 0;
const EXIT_INCOMPLETE = 2;

const ONE_FILE = { count: 1, codes: { EACCES: 1 }, directories: 0 };
const ONE_DIRECTORY = { count: 1, codes: { EACCES: 1 }, directories: 1 };
const NONE = { count: 0, codes: {}, directories: 0 };

let root: string;
const restore: Array<{ target: string; mode: number }> = [];

function run(args: string[]) {
  const res = spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf-8',
    timeout: 240_000,
    env: {
      ...process.env,
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      HOME: tempDir('hma-588-home-'),
    },
  });
  return { status: res.status, out: `${res.stdout ?? ''}${res.stderr ?? ''}`, stdout: res.stdout ?? '' };
}

interface Report {
  status: number | null;
  record: unknown;
  /** The paths the SCAN-UNREAD-001 findings name. */
  named: string[];
}

function report(command: 'check' | 'secure', dir: string): Report {
  const args = command === 'check' ? ['check', dir, '--offline', '--json'] : ['secure', dir, '--json'];
  const res = run(args);
  const body = JSON.parse(res.stdout.slice(res.stdout.indexOf('{'))) as any;
  // `check` lists its findings under `details`, `secure` under `findings`.
  const list: any[] = command === 'check' ? body.details ?? [] : body.findings ?? [];
  return {
    status: res.status,
    record: body.coverage?.unreadableInputs,
    named: list.filter(f => f.checkId === 'SCAN-UNREAD-001' && f.passed !== true).map(f => String(f.file)),
  };
}

/** Two benign sources, a package.json and a .gitignore: nothing to find. */
function tree(name: string): string {
  const dir = path.join(root, name);
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
  fs.writeFileSync(path.join(dir, '.gitignore'), 'node_modules/\n.env\n*.pem\n*.key\n');
  fs.writeFileSync(path.join(dir, 'package.json'), '{ "name": "fx588", "version": "1.0.0", "private": true }\n');
  fs.writeFileSync(path.join(dir, 'src', 'util.js'), 'function add(a,b){return a+b;}\nmodule.exports={add};\n');
  fs.writeFileSync(path.join(dir, 'src', 'greet.js'), 'module.exports = (n) => `hi ${n}`;\n');
  return dir;
}

const NOT_DENIED = 'the OS let this process through a mode-000 path (running as root?), so the fixture holds nothing unread';

/** A mode-000 file, proved unreadable by this process. */
function unreadableFile(file: string, text: string): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
  fs.chmodSync(file, 0o000);
  restore.push({ target: file, mode: 0o644 });
  let read = true;
  try { fs.readFileSync(file); } catch { read = false; }
  expect(read, NOT_DENIED).toBe(false);
}

/** A mode-000 directory holding one file, proved unlistable by this process. */
function unlistableDirectory(dir: string): void {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'notes.txt'), 'nothing of interest\n');
  fs.chmodSync(dir, 0o000);
  restore.push({ target: dir, mode: 0o755 });
  let listed = true;
  try { fs.readdirSync(dir); } catch { listed = false; }
  expect(listed, NOT_DENIED).toBe(false);
}

function reopen(target: string): void {
  const entry = restore.find(r => r.target === target);
  fs.chmodSync(target, entry ? entry.mode : 0o644);
}

beforeAll(() => {
  root = tempDir('hma-588-');
});

afterAll(() => {
  for (const { target, mode } of restore) {
    try { fs.chmodSync(target, mode); } catch { /* already gone */ }
  }
});

describe('#588 check <dir> carries the unread-input record secure carries', () => {
  it('a mode-000 file the semantic pass does not compile: one record, named, exit 2 on both commands', () => {
    const dir = tree('file');
    const file = path.join(dir, 'credentials.txt');
    unreadableFile(file, 'user=admin\n');

    const check = report('check', dir);
    const secure = report('secure', dir);
    expect(check.status).toBe(EXIT_INCOMPLETE);
    expect(check.record).toEqual(ONE_FILE);
    expect(check.named).toEqual(['credentials.txt']);
    expect(secure.status).toBe(check.status);
    expect(secure.record).toEqual(check.record);
    expect(secure.named).toEqual(check.named);

    // The record follows the mode, not the name: readable, the same file is
    // read and nothing is left unread.
    reopen(file);
    const after = report('check', dir);
    expect(after.record).toEqual(NONE);
    expect(after.named).toEqual([]);
    expect(after.status).toBe(EXIT_PASS);
    expect(report('secure', dir).record).toEqual(NONE);
  }, 300_000);

  it('a mode-000 directory met in discovery: one record of the directory kind, named, exit 2 on both commands', () => {
    const dir = tree('directory');
    const closed = path.join(dir, 'private');
    unlistableDirectory(closed);

    const check = report('check', dir);
    const secure = report('secure', dir);
    expect(check.status).toBe(EXIT_INCOMPLETE);
    expect(check.record).toEqual(ONE_DIRECTORY);
    expect(check.named).toEqual(['private/']);
    expect(secure.status).toBe(check.status);
    expect(secure.record).toEqual(check.record);
    expect(secure.named).toEqual(check.named);

    reopen(closed);
    const after = report('check', dir);
    expect(after.record).toEqual(NONE);
    expect(after.named).toEqual([]);
    expect(after.status).toBe(EXIT_PASS);
    expect(report('secure', dir).record).toEqual(NONE);
  }, 300_000);

  it('a mode-000 dist/: one record of the directory kind, named, exit 2 on both commands', () => {
    const dir = tree('dist');
    unlistableDirectory(path.join(dir, 'dist'));

    const check = report('check', dir);
    const secure = report('secure', dir);
    expect(check.status).toBe(EXIT_INCOMPLETE);
    expect(check.record).toEqual(ONE_DIRECTORY);
    expect(check.named).toEqual(['dist/']);
    expect(secure.status).toBe(check.status);
    expect(secure.record).toEqual(check.record);
    expect(secure.named).toEqual(check.named);
  }, 300_000);

  it('text: the header counts each kind and the path is named with its errno, at exit 2', () => {
    const withFile = tree('file-text');
    unreadableFile(path.join(withFile, 'credentials.txt'), 'user=admin\n');
    const file = run(['check', withFile, '--offline']);
    expect(file.status).toBe(EXIT_INCOMPLETE);
    expect(file.out).toMatch(/3 of 4 files analyzed · 1 could not be read/);
    expect(file.out).toMatch(/Not read\s+credentials\.txt\s+\(EACCES\)/);

    const withDirectory = tree('directory-text');
    unlistableDirectory(path.join(withDirectory, 'private'));
    const directory = run(['check', withDirectory, '--offline']);
    expect(directory.status).toBe(EXIT_INCOMPLETE);
    expect(directory.out).toMatch(/3 files analyzed · 1 directory not listed/);
    expect(directory.out).toMatch(/Not listed\s+private\/\s+\(EACCES\)/);
  }, 300_000);
});
