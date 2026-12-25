/**
 * The source checks (LOG-002 and the 26 from AUTH-003 to AUDIT-004), NET-005
 * and IO-001 select their files with `file.endsWith('.ts') ||
 * file.endsWith('.js')` in src/hardening/scanner.ts. Two things about that
 * selection are held here, in scans with default options.
 *
 * 1. The names it reads. A name is read when it ends with `.ts` or `.js`,
 *    whatever stands before: nothing at all (a top-level file named exactly
 *    `.js` or `.ts`), one character, a stem with dots, a declaration-style
 *    `.d.ts`, and, below the top level, a path in a sub-folder. LOG-002 cites
 *    the file it reports, so it shows each name; each of the other 26 checks
 *    fails on its own failing content in a top-level file named `.js` and in
 *    one named `.ts`.
 *
 * 2. What a file with another JavaScript-family extension (`.mts`, `.cts`,
 *    `.mjs`, `.cjs`, `.tsx` or `.jsx`) beside a failing file does to the
 *    record. 21 of the source checks, NET-005 and IO-001 pass as soon as one
 *    file they read holds a given word. `SETTLED_BY` gives, for each, a line
 *    that makes the check pass when it stands in a `.ts` file beside the
 *    failing one. With the same line in a file of each of those six
 *    extensions the check fails, at the severity it has without that file,
 *    and its record is the one it leaves without that file. Five more source
 *    checks (NET-004, API-003, SEC-004, IO-004 and ENCRYPT-003) judge each
 *    file they read on its own, as LOG-002 does. They are listed in
 *    `PER_FILE`, and their record with such a file beside the failing one is
 *    the record without it.
 *
 * 3. Which file the record cites. A record that cites a file cites the first
 *    one that matched, top-level files first, and LOG-002 cites a line while
 *    one file alone matched. For each of the 27 source checks the failing
 *    content stands in a `.ts` file under `src/` and again in a top-level
 *    file of each of the six extensions: the record is the one the `.ts` file
 *    leaves alone, and LOG-002 cites `src/login.ts` and its line.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { ScanResult, Severity } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';

type Rec = NonNullable<ScanResult['allFindings']>[number];

interface Cell {
  checkId: string;
  severity: Severity;
  file: string;
  content: string;
}

const PROBE_PACKAGE = '{"name":"probe","version":"1.0.0"}\n';
const LOGS_PASSWORD = 'export function login(password: string): void { console.log(password); }\n';

/** Typed `api`, a type every one of these checks applies to. */
const API_PROJECT = { 'pyproject.toml': '[project]\nname = "probe-api"\ndependencies = ["fastapi"]\n' };

/** A new directory holding `files` (paths relative to it), removed when the test ends. */
function project(files: Record<string, string>): string {
  const dir = tempDir('hma-source-names-');
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return dir;
}

function scan(dir: string): Promise<ScanResult> {
  return new HardeningScanner().scan({ targetDir: dir });
}

/** The one record a check left in `allFindings`, if any. */
function record(result: ScanResult, checkId: string): Rec | undefined {
  const hits = (result.allFindings ?? []).filter((f) => f.checkId === checkId);
  expect(hits.length, `${checkId} records`).toBeLessThanOrEqual(1);
  return hits[0];
}

const NO_HTTPS = "export const endpoint = 'http://localhost:8080';\n";
const ROUTES_ONLY = "export const routes = ['/users'];\n";
const PLAIN_FETCH = 'export async function call(url: string): Promise<Response> { return fetch(url); }\n';
const PLAIN_COOKIE =
  "export function setSession(res: { cookie(name: string, value: string): void }, id: string): void { res.cookie('sid', id); }\n";
const PLAIN_LOG = 'export function log(line: string): void { process.stdout.write(line); }\n';
// Assembled here so this file carries no connection-string literal.
const CONNECTION_SCHEME = ['postgres', '://'].join('');

/**
 * One failing file for each source check but LOG-002, as in
 * source-checks-read-below-the-top-level.test.ts.
 */
const CELLS: Cell[] = [
  { checkId: 'AUTH-003', severity: 'medium', file: 'session.ts', content: "export const sessionOptions = { name: 'sid' };\n" },
  { checkId: 'PROC-004', severity: 'medium', file: 'parse.ts', content: 'export function parse(input: string): unknown { return JSON.parse(input); }\n' },
  { checkId: 'NET-003', severity: 'high', file: 'client.ts', content: NO_HTTPS },
  { checkId: 'NET-004', severity: 'medium', file: 'routes.ts', content: "export const routes = ['/debug'];\n" },
  { checkId: 'API-001', severity: 'low', file: 'routes.ts', content: ROUTES_ONLY },
  {
    checkId: 'API-003',
    severity: 'high',
    file: 'upstream.ts',
    content: "export function upstream(req: { query: { k: string } }): string { return '/data?apiKey=' + req.query.k; }\n",
  },
  { checkId: 'API-004', severity: 'medium', file: 'routes.ts', content: ROUTES_ONLY },
  { checkId: 'SEC-004', severity: 'critical', file: 'db.ts', content: `export const databaseUrl = '${CONNECTION_SCHEME}localhost/app';\n` },
  {
    checkId: 'IO-004',
    severity: 'high',
    file: 'download.ts',
    content:
      "import { readFile } from 'node:fs/promises';\nexport async function download(req: { params: { name: string } }): Promise<Buffer> { return readFile(req.params.name); }\n",
  },
  { checkId: 'INJ-001', severity: 'high', file: 'handler.ts', content: 'export function handle(body: unknown): unknown { return body; }\n' },
  { checkId: 'INJ-002', severity: 'high', file: 'render.ts', content: "export function render(name: string): string { return '<p>' + name + '</p>'; }\n" },
  {
    checkId: 'INJ-003',
    severity: 'critical',
    file: 'find.ts',
    content:
      "export function find(db: { query(sql: string): unknown }, id: string): unknown { return db.query('SELECT * FROM users WHERE id = ' + id); }\n",
  },
  {
    checkId: 'INJ-004',
    severity: 'critical',
    file: 'list.ts',
    content: "import { exec } from 'node:child_process';\nexport function list(dir: string): void { exec(`ls ${dir}`); }\n",
  },
  { checkId: 'RATE-002', severity: 'low', file: 'call.ts', content: PLAIN_FETCH },
  { checkId: 'RATE-003', severity: 'medium', file: 'call.ts', content: PLAIN_FETCH },
  {
    checkId: 'RATE-004',
    severity: 'low',
    file: 'all.ts',
    content: 'export function all(urls: string[]): Promise<Response[]> { return Promise.all(urls.map((u) => fetch(u))); }\n',
  },
  { checkId: 'SESSION-001', severity: 'high', file: 'session.ts', content: PLAIN_COOKIE },
  { checkId: 'SESSION-002', severity: 'medium', file: 'session.ts', content: PLAIN_COOKIE },
  {
    checkId: 'SESSION-004',
    severity: 'medium',
    file: 'token.ts',
    content: "export function saveToken(token: string): void { localStorage.setItem('token', token); }\n",
  },
  {
    checkId: 'ENCRYPT-001',
    severity: 'high',
    file: 'store.ts',
    content: 'export function store(db: { insert(row: string): void }, row: string): void { db.insert(row); }\n',
  },
  {
    checkId: 'ENCRYPT-002',
    severity: 'critical',
    file: 'users.ts',
    content: 'export function savePassword(db: { insert(row: string): void }, password: string): void { db.insert(password); }\n',
  },
  {
    checkId: 'ENCRYPT-003',
    severity: 'high',
    file: 'digest.ts',
    content: "import { createHash } from 'node:crypto';\nexport const digest = (s: string): string => createHash('md5').update(s).digest('hex');\n",
  },
  { checkId: 'ENCRYPT-004', severity: 'high', file: 'client.ts', content: NO_HTTPS },
  {
    checkId: 'AUDIT-001',
    severity: 'medium',
    file: 'remove.ts',
    content: 'export function remove(db: { delete(id: string): void }, id: string): void { db.delete(id); }\n',
  },
  { checkId: 'AUDIT-002', severity: 'low', file: 'log.ts', content: PLAIN_LOG },
  { checkId: 'AUDIT-004', severity: 'high', file: 'log.ts', content: PLAIN_LOG },
];

/** The two checks that list the scanned root themselves, each behind a dependency. */
const dependsOn = (name: string): string => JSON.stringify({ name: 'probe', version: '1.0.0', dependencies: { [name]: '1.0.0' } }) + '\n';
const ROOT_LISTING: Array<Cell & { packageJson: string }> = [
  { checkId: 'NET-005', severity: 'high', file: 'app.ts', content: 'export const a = 1;\n', packageJson: dependsOn('ws') },
  { checkId: 'IO-001', severity: 'high', file: 'app.ts', content: 'export const a = 1;\n', packageJson: dependsOn('multer') },
];

const note = (word: string): string => `export const notes = ${JSON.stringify([word])};\n`;

/** For each check a file beside the failing one can settle: a line that settles it from a `.ts` file. */
const SETTLED_BY: Record<string, string> = {
  'AUTH-003': note('httpOnly: true'),
  'PROC-004': 'export function safe(run: () => void): void { try { run(); } catch { /* reported elsewhere */ } }\n',
  'NET-003': note('https'),
  'API-001': note('/api/v1'),
  'API-004': note('X-Frame-Options'),
  'INJ-001': note('zod'),
  'INJ-002': note('escapeHtml'),
  'INJ-003': note('parameterized'),
  'INJ-004': note('spawn('),
  'RATE-002': note('backoff'),
  'RATE-003': note('timeout'),
  'RATE-004': note('p-limit'),
  'SESSION-001': note('httpOnly'),
  'SESSION-002': note('maxAge'),
  'SESSION-004': note('keytar'),
  'ENCRYPT-001': note('aes-'),
  'ENCRYPT-002': note('argon2'),
  'ENCRYPT-004': note('rejectUnauthorized'),
  'AUDIT-001': note('winston'),
  'AUDIT-002': note('maxFiles'),
  'AUDIT-004': note('redact'),
  'NET-005': note('verifyClient'),
  'IO-001': note('fileFilter'),
};

/** Source checks whose record depends on each file alone. */
const PER_FILE = ['NET-004', 'API-003', 'SEC-004', 'IO-004', 'ENCRYPT-003'];

interface Subject extends Cell {
  base: Record<string, string>;
}

const SUBJECTS: Subject[] = [
  ...CELLS.map((cell) => ({ ...cell, base: API_PROJECT as Record<string, string> })),
  ...ROOT_LISTING.map(({ packageJson, ...cell }) => ({ ...cell, base: { ...API_PROJECT, 'package.json': packageJson } })),
];

/** The JavaScript-family extensions other than `.ts` and `.js`. */
const EXTENSIONS = ['.mts', '.cts', '.mjs', '.cjs', '.tsx', '.jsx'] as const;

describe('the names the source checks read', () => {
  const READ_BEFORE = (name: string): boolean => name.endsWith('.ts') || name.endsWith('.js');
  const STEMS_AT_TOP = ['', 'a', 'a.b.c', 'a.d', '.a'];
  const STEMS_BELOW = [path.join('src', 'a'), path.join('src', 'a.b.c'), path.join('src', 'lib', 'a.d')];
  const NAMES = ['.ts', '.js'].flatMap((ext) => [...STEMS_AT_TOP, ...STEMS_BELOW].map((stem) => stem + ext));

  it('holds a file whose whole name is the extension, for both extensions', () => {
    expect(NAMES).toContain('.js');
    expect(NAMES).toContain('.ts');
    for (const name of NAMES) expect(READ_BEFORE(name), name).toBe(true);
  });

  it.each(NAMES)('LOG-002 reports the line in %s at high', async (name) => {
    const result = await scan(project({ 'package.json': PROBE_PACKAGE, [name]: LOGS_PASSWORD }));
    expect(record(result, 'LOG-002')).toMatchObject({ passed: false, severity: 'high', file: name, line: 1 });
  });

  it('LOG-002 reports a top-level file named .js beside files with ordinary names', async () => {
    const result = await scan(
      project({ 'package.json': PROBE_PACKAGE, 'index.ts': 'export const a = 1;\n', '.js': LOGS_PASSWORD, 'src/util.ts': 'export const b = 2;\n' }),
    );
    expect(record(result, 'LOG-002')).toMatchObject({ passed: false, severity: 'high', file: '.js', line: 1 });
  });

  describe.each(['.js', '.ts'])('a top-level file named %s', (name) => {
    it.each(CELLS)('$checkId fails on its failing content at $severity', async ({ checkId, severity, content }) => {
      const found = record(await scan(project({ ...API_PROJECT, [name]: content })), checkId);
      expect(found).toMatchObject({ passed: false, severity });
      expect(found?.notApplicable).toBeUndefined();
    });
  });
});

describe('a failing file with a file of another JavaScript-family extension beside it', () => {
  it('covers every source check but LOG-002, and the two checks that list the root', () => {
    const ids = SUBJECTS.map((s) => s.checkId).sort();
    expect([...Object.keys(SETTLED_BY), ...PER_FILE].sort()).toEqual(ids);
    expect(ids).toHaveLength(28);
  });

  describe.each(SUBJECTS.filter((s) => s.checkId in SETTLED_BY))('$checkId', ({ checkId, severity, file, content, base }) => {
    const settling = SETTLED_BY[checkId];

    it('fails alone, and passes with the settling line in a .ts file beside it', async () => {
      expect(record(await scan(project({ ...base, [file]: content })), checkId)).toMatchObject({ passed: false, severity });
      expect(record(await scan(project({ ...base, [file]: content, 'beside.ts': settling })), checkId)).toMatchObject({ passed: true });
    });

    it.each(EXTENSIONS)(`fails at ${severity} with the settling line in a %s file beside it`, async (ext) => {
      const alone = record(await scan(project({ ...base, [file]: content })), checkId);
      const beside = record(await scan(project({ ...base, [file]: content, [`beside${ext}`]: settling })), checkId);
      expect(beside).toMatchObject({ passed: false, severity });
      expect(beside).toEqual(alone);
    });
  });

  describe.each(SUBJECTS.filter((s) => PER_FILE.includes(s.checkId)))('$checkId', ({ checkId, severity, file, content, base }) => {
    it.each(EXTENSIONS)(`fails at ${severity} with a %s file beside it`, async (ext) => {
      const alone = record(await scan(project({ ...base, [file]: content })), checkId);
      const beside = record(await scan(project({ ...base, [file]: content, [`beside${ext}`]: 'export const a = 1;\n' })), checkId);
      expect(beside).toMatchObject({ passed: false, severity });
      expect(beside).toEqual(alone);
    });
  });
});

describe('a failing .ts file under src/, with the same content in a top-level file of another JavaScript-family extension', () => {
  const CITED: Subject[] = [
    { checkId: 'LOG-002', severity: 'high', file: 'login.ts', content: LOGS_PASSWORD, base: { 'package.json': PROBE_PACKAGE } },
    ...CELLS.map((cell) => ({ ...cell, base: API_PROJECT as Record<string, string> })),
  ];

  it('covers the 27 source checks', () => {
    expect(new Set(CITED.map((s) => s.checkId)).size).toBe(27);
    expect(CITED).toHaveLength(27);
  });

  describe.each(CITED)('$checkId', ({ checkId, severity, file, content, base }) => {
    const below = path.join('src', file);

    it(`fails at ${severity} on the file under src/`, async () => {
      const alone = record(await scan(project({ ...base, [below]: content })), checkId);
      expect(alone).toMatchObject({ passed: false, severity });
      expect(alone?.notApplicable).toBeUndefined();
      if (alone?.file !== undefined) expect(alone.file).toBe(below);
    });

    it.each(EXTENSIONS)('leaves the same record with the content in a top-level %s file as well', async (ext) => {
      const alone = record(await scan(project({ ...base, [below]: content })), checkId);
      const beside = record(await scan(project({ ...base, [below]: content, [`first${ext}`]: content })), checkId);
      expect(beside).toMatchObject({ passed: false, severity });
      expect(beside).toEqual(alone);
    });
  });

  it.each(EXTENSIONS)('LOG-002 cites src/login.ts and its line with the content in a top-level %s file as well', async (ext) => {
    const below = path.join('src', 'login.ts');
    const result = await scan(project({ 'package.json': PROBE_PACKAGE, [below]: LOGS_PASSWORD, [`first${ext}`]: LOGS_PASSWORD }));
    expect(record(result, 'LOG-002')).toMatchObject({ passed: false, severity: 'high', file: below, line: 1 });
  });
});
