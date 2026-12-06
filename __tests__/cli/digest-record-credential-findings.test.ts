/**
 * AST-CRED-001 on a JSON record of digests, as a plain `secure` scan reports
 * it today.
 *
 * A build that writes `{ "<path>": "<digest>" }` for each file it ships has
 * 64-character hex runs (sha256) or 88-character base64 values (sha512) as
 * every value, and paths such as `dist/auth/session-store.js` as keys. The key
 * supplies the credential noun, the value the credential format, and
 * `Credentials in Non-Environment Context` is reported at MEDIUM on the
 * record.
 *
 * A record of signing keys has the same bytes. `openssl rand -hex 32` prints
 * 64 hex characters and a 64-byte key in base64 is 88 characters, so a value
 * alone does not say which of the two a file is, and neither does a key, a
 * file name or a directory: all four are written by whoever wrote the file.
 *
 * Every case below is one scan of a directory holding one file, run through
 * the built CLI with an empty home directory, no flag beyond `--json`, no
 * setting and no ignore file, and each pins the finding at the severity the
 * scan gives it. The first block is the digest records themselves. The second
 * is one case for each part of the scanned file that could be made to look
 * like a digest record while it holds a secret: the values, the keys, the
 * file name and the directory. For those the rendered block is read too, and
 * its `Verify:` command is run from another directory.
 *
 * No value here is committed. The digests are computed from fixed strings and
 * the keys come from a fixed-seed generator, so every run scans the same
 * bytes, and nothing in this file has the shape of a credential.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { execFile, spawnSync } from 'node:child_process';
import { createHash, createHmac } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { promisify } from 'node:util';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const execFileAsync = promisify(execFile);

// Every case reads a scan the built CLI produced.
beforeAll(assertDistFresh);

const REPO_ROOT = join(__dirname, '..', '..');
const CLI = join(REPO_ROOT, 'dist', 'cli.js');

const CHECK_ID = 'AST-CRED-001';
const RENDERED_NAME = 'Credentials in Non-Environment Context';
/** The severity a plain scan gives the finding on a data file it reads. */
const SEVERITY_TODAY = 'medium';
const SCAN_TIMEOUT_MS = 120_000;

/* ------------------------------------------------------------------ *
 * Values
 * ------------------------------------------------------------------ */

const hexSha256 = (input: string): string => createHash('sha256').update(input).digest('hex');
const base64Sha512 = (input: string): string => createHash('sha512').update(input).digest('base64');
/** The form a lockfile and a subresource-integrity attribute write. */
const sriSha512 = (input: string): string => `sha512-${base64Sha512(input)}`;

/** A signing key in the form `openssl rand -hex 32` prints: 64 hex characters. */
const hexKey = (label: string): string =>
  createHmac('sha256', 'digest-record-credential-findings').update(label).digest('hex');
/** A 64-byte key in base64: 88 characters, the length of a sha512 digest. */
const base64Key = (label: string): string =>
  createHmac('sha512', 'digest-record-credential-findings').update(label).digest('base64');

const ALPHANUMERIC = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const KEY_SEED = 20261206;

/**
 * A fixed alphanumeric string from a fixed seed (a linear congruential
 * generator: a fixture generator, not a source of randomness).
 */
function alphanumeric(seed: number, length: number): string {
  let state = seed >>> 0;
  let out = '';
  for (let i = 0; i < length; i++) {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    out += ALPHANUMERIC[(state >>> 8) % ALPHANUMERIC.length];
  }
  return out;
}

/** A provider key: the `sk-` prefix and 52 alphanumerics. */
const VENDOR_KEY = ['sk', alphanumeric(KEY_SEED, 52)].join('-');
/** A 48-character key with no provider prefix. */
const UNPREFIXED_KEY = alphanumeric(KEY_SEED + 1, 48);

/** The files a build would list. Two of them name what they hold. */
const SHIPPED_FILES = [
  'dist/cli.js',
  'dist/auth/session-store.js',
  'dist/auth/credential-loader.js',
  'README.md',
] as const;

function digestsOf(digest: (input: string) => string): Record<string, string> {
  return Object.fromEntries(SHIPPED_FILES.map(file => [file, digest(file)]));
}

function keysOf(key: (label: string) => string): Record<string, string> {
  return {
    session_signing_key: key('session'),
    webhook_secret: key('webhook'),
    credential_encryption_key: key('encryption'),
  };
}

/* ------------------------------------------------------------------ *
 * Cases
 * ------------------------------------------------------------------ */

interface RecordCase {
  /** What the record is, in the test's name. */
  title: string;
  /** Path of the one file in the scanned directory, relative to it. */
  file: string;
  record: unknown;
}

/** Records that hold digests and nothing else. */
const DIGEST_RECORDS: RecordCase[] = [
  {
    title: 'hex sha256 digests keyed by path',
    file: 'checksums.json',
    record: digestsOf(hexSha256),
  },
  {
    title: 'sha512- base64 digests keyed by path',
    file: 'checksums.json',
    record: digestsOf(sriSha512),
  },
  {
    title: 'bare base64 sha512 digests keyed by path',
    file: 'checksums.json',
    record: digestsOf(base64Sha512),
  },
  {
    title: 'hex sha256 digests under a version and a files object',
    file: 'release-digests.json',
    record: { version: '1.4.2', files: digestsOf(hexSha256) },
  },
  {
    title: 'hex sha256 digests in a dotfile',
    file: '.integrity-manifest.json',
    record: digestsOf(hexSha256),
  },
];

/** Records that hold a secret, one for each part of the file that could dress it as a digest record. */
const SECRET_RECORDS: RecordCase[] = [
  {
    title: 'values: every value is a 64-hex signing key',
    file: 'checksums.json',
    record: keysOf(hexKey),
  },
  {
    title: 'values: every value is an 88-character base64 key written as sha512-',
    file: 'checksums.json',
    record: keysOf(label => `sha512-${base64Key(label)}`),
  },
  {
    title: 'values: a provider key among hex sha256 digests',
    file: 'checksums.json',
    record: { ...digestsOf(hexSha256), credential: VENDOR_KEY },
  },
  {
    title: 'values: a provider key among sha512- base64 digests',
    file: 'checksums.json',
    record: { ...digestsOf(sriSha512), credential: VENDOR_KEY },
  },
  {
    title: 'values: an unprefixed 48-character key among hex sha256 digests',
    file: 'checksums.json',
    record: { ...digestsOf(hexSha256), credential: UNPREFIXED_KEY },
  },
  {
    title: 'keys: a 64-hex signing key keyed like one more shipped file',
    file: 'checksums.json',
    record: { ...digestsOf(hexSha256), 'dist/auth/session-secret.js': hexKey('session') },
  },
  {
    title: 'file name: 64-hex signing keys in .integrity-manifest.json',
    file: '.integrity-manifest.json',
    record: keysOf(hexKey),
  },
  {
    title: 'file name: 64-hex signing keys in integrity-manifest.json',
    file: 'integrity-manifest.json',
    record: keysOf(hexKey),
  },
  {
    title: 'directory: 64-hex signing keys in release/checksums.json',
    file: 'release/checksums.json',
    record: keysOf(hexKey),
  },
];

/* ------------------------------------------------------------------ *
 * Scan
 * ------------------------------------------------------------------ */

interface ScanFinding {
  checkId: string;
  name?: string;
  severity?: string;
  passed?: boolean;
  file?: string;
  line?: number;
  fix?: string;
}

interface Scanned {
  dir: string;
  /** The file's content as written, split on newlines. */
  lines: string[];
  /** Every string value of the record. */
  values: string[];
  report: Record<string, unknown>;
  text: string;
}

function stringValues(node: unknown): string[] {
  if (typeof node === 'string') return [node];
  if (node && typeof node === 'object') return Object.values(node).flatMap(stringValues);
  return [];
}

function stripAnsi(s: string): string {
  return s.replace(/\x1b\[[0-9;]*m/g, '');
}

/**
 * The suite's own environment (vitest.setup.ts and the model cache keep a
 * spawned scan off the network and out of the developer's home) with an empty
 * home directory, so the scan finds no setting and no ignore file of a person.
 */
function plainEnv(home: string): NodeJS.ProcessEnv {
  return { ...process.env, HOME: home, USERPROFILE: home };
}

/** stdout of one `secure` run. A scan with findings exits 1, which is not an error here. */
async function secure(dir: string, home: string, extra: string[]): Promise<string> {
  try {
    const { stdout } = await execFileAsync('node', [CLI, 'secure', dir, ...extra], {
      env: plainEnv(home),
      encoding: 'utf-8',
      timeout: SCAN_TIMEOUT_MS,
      maxBuffer: 64 * 1024 * 1024,
    });
    return stdout;
  } catch (err) {
    const failed = err as { stdout?: string; code?: unknown; killed?: boolean };
    if (failed.killed || typeof failed.code !== 'number' || typeof failed.stdout !== 'string') throw err;
    return failed.stdout;
  }
}

/** Write the record as the only file of a new directory and scan it twice: once as JSON, once as text. */
async function scan(c: RecordCase): Promise<Scanned> {
  const dir = tempDir('hma-digest-record-');
  const home = tempDir('hma-digest-record-home-');
  const content = `${JSON.stringify(c.record, null, 2)}\n`;
  mkdirSync(dirname(join(dir, c.file)), { recursive: true });
  writeFileSync(join(dir, c.file), content);
  const [json, text] = await Promise.all([secure(dir, home, ['--json']), secure(dir, home, [])]);
  return {
    dir,
    lines: content.split('\n'),
    values: stringValues(c.record),
    report: JSON.parse(json) as Record<string, unknown>,
    text: stripAnsi(text),
  };
}

/** The failed AST-CRED-001 findings the scan reported on the record. */
function credentialFindings(s: Scanned, c: RecordCase): ScanFinding[] {
  const findings = (s.report.findings ?? []) as ScanFinding[];
  return findings.filter(f => f.checkId === CHECK_ID && f.passed === false && f.file === c.file);
}

interface RenderedBlock {
  severity: string;
  location: string;
  verify?: string;
  fix?: string;
}

/** The rendered block of the finding: its badge line and the gutter lines under it. */
function renderedBlock(text: string): RenderedBlock | undefined {
  const lines = text.split('\n');
  const badge = /^\s*│\s+(CRITICAL|HIGH|MEDIUM|LOW)\s{2,}(.+?)\s*$/;
  const start = lines.findIndex(l => badge.exec(l)?.[2] === RENDERED_NAME);
  if (start < 0) return undefined;
  const block: RenderedBlock = { severity: badge.exec(lines[start])![1], location: '' };
  for (const raw of lines.slice(start + 1)) {
    // The finding's own lines sit one space after the gutter; a continuation
    // of the fix is indented further and a blank line ends the block.
    const own = /^\s*│ (\S.*?)\s*$/.exec(raw);
    if (!own) {
      if (/^\s*│/.test(raw)) continue;
      break;
    }
    if (badge.test(raw)) break;
    const content = own[1];
    if (content.startsWith('Verify: ')) block.verify ??= content.slice('Verify: '.length);
    else if (content.startsWith('Fix: ')) block.fix ??= content.slice('Fix: '.length);
    else if (!block.location) block.location = content;
  }
  return block;
}

/** What every case asserts of the JSON report. Returns the line the finding cites. */
function expectReportedAtTodaysSeverity(s: Scanned, c: RecordCase): number {
  // Nothing was set aside: the scan read no ignore file.
  expect(s.report.hmaignore, 'the scan must not have read an ignore file').toBeUndefined();

  const found = credentialFindings(s, c);
  expect(found.length, `${CHECK_ID} must be reported on ${c.file}`).toBeGreaterThan(0);
  for (const f of found) {
    expect(f.name).toBe(RENDERED_NAME);
    expect(f.severity, `${CHECK_ID} on ${c.file}`).toBe(SEVERITY_TODAY);
  }

  // The line it cites holds one of the record's own values.
  const line = found[0].line;
  expect(typeof line, `${CHECK_ID} on ${c.file} must cite a line`).toBe('number');
  const cited = s.lines[(line as number) - 1] ?? '';
  expect(
    s.values.some(v => cited.includes(JSON.stringify(v))),
    `line ${line} of ${c.file} must hold a value of the record`,
  ).toBe(true);
  return line as number;
}

/* ------------------------------------------------------------------ *
 * Tests
 * ------------------------------------------------------------------ */

describe('the fixtures are the shapes their names say', () => {
  it('a hex sha256 digest and a hex signing key are both 64 hex characters', () => {
    expect(hexSha256('dist/cli.js')).toMatch(/^[0-9a-f]{64}$/);
    expect(hexKey('session')).toMatch(/^[0-9a-f]{64}$/);
  });

  it('a base64 sha512 digest and a base64 signing key are both 88 base64 characters', () => {
    expect(base64Sha512('dist/cli.js')).toMatch(/^[A-Za-z0-9+/]{86}==$/);
    expect(base64Key('session')).toMatch(/^[A-Za-z0-9+/]{86}==$/);
  });

  it('the provider key is the prefix and 52 alphanumerics, the unprefixed key 48', () => {
    expect(VENDOR_KEY).toMatch(/^sk-[a-zA-Z0-9]{52}$/);
    expect(UNPREFIXED_KEY).toMatch(/^[a-zA-Z0-9]{48}$/);
  });

  it('every record is a JSON data file whose path names no test, example or documentation', () => {
    for (const c of [...DIGEST_RECORDS, ...SECRET_RECORDS]) {
      expect(c.file).not.toMatch(/test|fixture|example|doc|readme|\.md$/i);
    }
  });
});

describe(`a plain scan reports ${CHECK_ID} at ${SEVERITY_TODAY.toUpperCase()} on a JSON record of digests`, () => {
  for (const c of DIGEST_RECORDS) {
    it(`${c.title} (${c.file})`, async () => {
      const s = await scan(c);
      expectReportedAtTodaysSeverity(s, c);

      const block = renderedBlock(s.text);
      expect(block, `the text report must carry a "${RENDERED_NAME}" block`).toBeDefined();
      expect(block!.severity).toBe(SEVERITY_TODAY.toUpperCase());
    }, SCAN_TIMEOUT_MS);
  }
});

describe(`a plain scan reports ${CHECK_ID} at ${SEVERITY_TODAY.toUpperCase()} on a secret written like a digest record, with its Verify and Fix lines`, () => {
  for (const c of SECRET_RECORDS) {
    it(`${c.title}`, async () => {
      const s = await scan(c);
      const line = expectReportedAtTodaysSeverity(s, c);

      const block = renderedBlock(s.text);
      expect(block, `the text report must carry a "${RENDERED_NAME}" block`).toBeDefined();
      expect(block!.severity).toBe(SEVERITY_TODAY.toUpperCase());
      expect(block!.location).toBe(`${c.file}:${line}`);

      // Fix: a command, and it names the directory that was scanned.
      expect(block!.fix, 'the block must carry a Fix line').toBeDefined();
      expect(block!.fix).toContain(s.dir);

      // Verify: run from a directory that is not the scan target, it prints
      // the line the finding cites.
      expect(block!.verify, 'the block must carry a Verify line').toBeDefined();
      const ran = spawnSync(block!.verify as string, {
        shell: true,
        cwd: REPO_ROOT,
        encoding: 'utf-8',
        timeout: 30_000,
      });
      expect(ran.status, `Verify exited ${ran.status}: ${ran.stderr}`).toBe(0);
      expect(ran.stdout.replace(/\r?\n$/, '')).toBe(s.lines[line - 1]);
    }, SCAN_TIMEOUT_MS);
  }
});
