/**
 * The findings of the source checks on a default scan, on a tree that also
 * holds a `dist/`.
 *
 * 21 of the 27 source checks (`sourceCheckFiles`) are decided by words: each
 * looks, in the files it reads, for a word that names its safeguard (INJ-003
 * for `prisma`, ENCRYPT-002 for `bcrypt`). A default scan takes `dist/` for
 * build output and leaves it to `--include-dist`, so these findings are
 * decided by the files outside it. This file pins that, with no flag, setting
 * or ignore file: each of the 21 findings is reported at its severity,
 * whatever `dist/` holds.
 *
 * The fixture is one source file, `src/app.js`, on which all 21 checks fail.
 * The cells:
 *
 *   premise   — the 21 findings on the fixture alone, each at its severity;
 *   words     — one test per word a check looks for (84 of them): with the
 *               word in `dist/b.js` every one of the 21 records is the record
 *               of the fixture alone. The control in the same test puts the
 *               same file at `src/b.js`, where the scan reads it, and the
 *               word's check passes: so the word is one the check looks for,
 *               and the `dist/` half of the test does not hold on a wrong
 *               word;
 *   places    — one test per place and extension a `dist/` file can have
 *               (`dist/` at the root, a directory deeper, below the top
 *               level, `.js` and `.ts`), the file holding every word at
 *               once: the 21 records are again those of the fixture alone.
 *               The control puts that file at `src/b.js` and all 21 pass.
 *
 * Every tree is scanned once, before the tests, several scans at a time: a
 * scan of a tree this small spends most of its time waiting, and one after
 * another the 177 of them take over a minute. Each scan has its own scanner
 * and its own directory.
 *
 * A change to what these checks read under `dist/` leaves this file as it is.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { ScanResult, Severity } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';

type Rec = NonNullable<ScanResult['allFindings']>[number];

/**
 * Typed `api` through `pyproject.toml`, a type each of the 21 checks applies
 * to, with no `.json` at the root (some of the checks read `.json` there too).
 * `src/app.js` holds none of the words below, and a shell call built from a
 * template string, which is what INJ-004 fails on.
 */
const FIXTURE: Record<string, string> = {
  'pyproject.toml': '[project]\nname = "probe-api"\ndependencies = ["fastapi"]\n',
  'src/app.js':
    "const { exec } = require('node:child_process');\n" +
    'function list(dir) { exec(`ls ${dir}`); }\n' +
    'module.exports = { list };\n',
};

/**
 * Each word-decided source check, the severity of its finding, and each text
 * it looks for, taken from the check's own condition in
 * `src/hardening/scanner.ts`.
 */
const CHECKS: Array<{ checkId: string; severity: Severity; words: string[] }> = [
  { checkId: 'AUTH-003', severity: 'medium', words: ['express-session', 'cookie-session', 'secure: true', 'httpOnly: true'] },
  // Both words are required.
  { checkId: 'PROC-004', severity: 'medium', words: ['try {} catch (e) {}'] },
  { checkId: 'NET-003', severity: 'high', words: ['https', 'SSL', 'TLS'] },
  { checkId: 'API-001', severity: 'low', words: ['/api/v1', '/api/v2', 'version'] },
  { checkId: 'API-004', severity: 'medium', words: ['X-Content-Type-Options', 'X-Frame-Options', 'Content-Security-Policy'] },
  { checkId: 'INJ-001', severity: 'high', words: ['zod', 'joi', 'yup', 'validate(', 'sanitize(', 'schema.'] },
  { checkId: 'INJ-002', severity: 'high', words: ['escapeHtml', 'sanitizeHtml', 'DOMPurify', 'xss(', 'encode('] },
  {
    checkId: 'INJ-003',
    severity: 'critical',
    // `?` counts only beside `query(`.
    words: ['parameterized', 'prepared', '$1', "query('select ?')", 'prisma', 'knex', 'sequelize'],
  },
  {
    checkId: 'INJ-004',
    severity: 'critical',
    // The check looks at each file with a shell call: for a template
    // expression in it, and for the names of three safeguards.
    words: [
      "exec('ls')",
      'exec(`ls ${dir}`) execFile',
      'exec(`ls ${dir}`) shell: false',
      'exec(`ls ${dir}`) shellEscape',
      "spawn('ls')",
      'spawn(`ls ${dir}`) execFile',
      'spawn(`ls ${dir}`) shell: false',
      'spawn(`ls ${dir}`) shellEscape',
    ],
  },
  { checkId: 'RATE-002', severity: 'low', words: ['retry', 'backoff', 'exponential', 'p-retry'] },
  { checkId: 'RATE-003', severity: 'medium', words: ['timeout', 'Timeout', 'TIMEOUT'] },
  { checkId: 'RATE-004', severity: 'low', words: ['p-limit', 'semaphore', 'concurrency', 'maxConcurrent'] },
  { checkId: 'SESSION-001', severity: 'high', words: ['httpOnly', 'secure: true', 'sameSite'] },
  { checkId: 'SESSION-002', severity: 'medium', words: ['maxAge', 'expiresIn', 'ttl', 'sessionTimeout'] },
  { checkId: 'SESSION-004', severity: 'medium', words: ['keytar', 'secure-store', 'keychain', 'credential-store'] },
  { checkId: 'ENCRYPT-001', severity: 'high', words: ['crypto', 'encrypt', 'aes-', 'sodium'] },
  { checkId: 'ENCRYPT-002', severity: 'critical', words: ['bcrypt', 'argon2', 'scrypt', 'pbkdf2'] },
  { checkId: 'ENCRYPT-004', severity: 'high', words: ['https', 'tls', 'ssl', 'rejectUnauthorized'] },
  { checkId: 'AUDIT-001', severity: 'medium', words: ['audit', 'winston', 'pino', 'bunyan'] },
  { checkId: 'AUDIT-002', severity: 'low', words: ['rotate', 'maxFiles', 'maxSize'] },
  { checkId: 'AUDIT-004', severity: 'high', words: ['redact', 'mask', 'sanitize'] },
];

const WORD_CELLS = CHECKS.flatMap(({ checkId, words }) => words.map((word) => ({ checkId, word })));

/** A source file whose text holds `text`. */
const holding = (text: string): string => `module.exports = ${JSON.stringify(text)};\n`;

/** One source file holding every word of every check. */
const EVERY_WORD = holding(WORD_CELLS.map((c) => c.word).join('\n'));

/** Where a file under a `dist/` directory can sit, and with which extension. */
const DIST_PLACES = ['dist/b.js', 'dist/b.ts', 'dist/lib/b.js', 'dist/lib/b.ts', 'packages/a/dist/b.js', 'src/dist/b.ts'];

/** A new directory holding `files` (paths relative to it), removed when this file's tests end. */
function project(files: Record<string, string>): string {
  const dir = tempDir('hma-src-dist-');
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}

/** The trees of this file, by the name its tests ask for them with. */
const TREES = new Map<string, Record<string, string>>([
  ['alone', FIXTURE],
  ...WORD_CELLS.flatMap(({ word }, i): Array<[string, Record<string, string>]> => [
    [`word ${i} under dist/`, { ...FIXTURE, 'dist/b.js': holding(word) }],
    [`word ${i} under src/`, { ...FIXTURE, 'src/b.js': holding(word) }],
  ]),
  ['every word under src/', { ...FIXTURE, 'src/b.js': EVERY_WORD }],
  ...DIST_PLACES.map((place): [string, Record<string, string>] => [`every word at ${place}`, { ...FIXTURE, [place]: EVERY_WORD }]),
  ['every word at every place', { ...FIXTURE, ...Object.fromEntries(DIST_PLACES.map((place) => [place, EVERY_WORD])) }],
]);

const SCANS_AT_A_TIME = 16;
const scanned = new Map<string, Rec[]>();

beforeAll(async () => {
  const names = [...TREES.keys()];
  for (let at = 0; at < names.length; at += SCANS_AT_A_TIME) {
    await Promise.all(
      names.slice(at, at + SCANS_AT_A_TIME).map(async (name) => {
        // A default scan: the target and nothing else.
        const result = await new HardeningScanner().scan({ targetDir: project(TREES.get(name)!) });
        scanned.set(name, result.allFindings ?? []);
      }),
    );
  }
});

/** The one record each of the 21 checks left on the named tree. */
function records(name: string): Map<string, Rec> {
  const all = scanned.get(name);
  expect(all, `the scan of "${name}"`).toBeDefined();
  const byId = new Map<string, Rec>();
  for (const { checkId } of CHECKS) {
    const hits = all!.filter((f) => f.checkId === checkId);
    expect(hits.length, `${checkId} records on "${name}"`).toBe(1);
    byId.set(checkId, hits[0]);
  }
  return byId;
}

/** Every one of the 21 findings, failing at its severity. */
function expectAllReported(got: Map<string, Rec>): void {
  for (const { checkId, severity } of CHECKS) {
    const rec = got.get(checkId);
    expect(rec, checkId).toMatchObject({ checkId, passed: false, severity });
    expect(rec?.notApplicable, `${checkId} applies`).toBeUndefined();
  }
}

/** Every one of the 21 records is the record the fixture alone gives. */
function expectAsAlone(got: Map<string, Rec>): void {
  const alone = records('alone');
  expectAllReported(got);
  for (const { checkId } of CHECKS) expect(got.get(checkId), checkId).toEqual(alone.get(checkId));
}

describe('premise: the fixture alone', () => {
  it('each of the 21 word-decided source checks fails on the fixture, at its severity', () => {
    expect(CHECKS).toHaveLength(21);
    expect(new Set(CHECKS.map((c) => c.checkId)).size).toBe(21);
    expectAllReported(records('alone'));
  });

  it('every tree of this file was scanned', () => {
    expect(TREES.size).toBe(1 + 2 * WORD_CELLS.length + 1 + DIST_PLACES.length + 1);
    expect([...scanned.keys()].sort()).toEqual([...TREES.keys()].sort());
  });
});

describe('words: a word a check looks for, held by a file under dist/', () => {
  it('covers 84 words', () => {
    expect(WORD_CELLS).toHaveLength(84);
  });

  it.each(WORD_CELLS.map((cell, i) => ({ ...cell, i })))(
    '$checkId, $word: every finding stays as it is on the fixture alone',
    ({ checkId, i }) => {
      expectAsAlone(records(`word ${i} under dist/`));
      // Control: where the scan reads the file, this word decides this check.
      expect(records(`word ${i} under src/`).get(checkId), `${checkId} with the word under src/`).toMatchObject({ passed: true });
    },
  );
});

describe('places: every word at once, in each place a dist/ file can have', () => {
  it('control: the file at src/b.js is read, and all 21 checks pass', () => {
    const inSrc = records('every word under src/');
    for (const { checkId } of CHECKS) expect(inSrc.get(checkId), checkId).toMatchObject({ passed: true });
  });

  it.each(DIST_PLACES)('%s: every finding stays as it is on the fixture alone', (place) => {
    expectAsAlone(records(`every word at ${place}`));
  });

  it('all the places at once: every finding stays as it is on the fixture alone', () => {
    expectAsAlone(records('every word at every place'));
  });
});
