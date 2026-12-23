/**
 * #1305 — a JSON Web Token written into a source file is reported by the shape
 * of its value, with the file and the line, whatever the identifier in front
 * of it is called.
 *
 * Every tree here is scanned by the built CLI in its default mode, with no
 * flag, setting or ignore file, and every credential-shaped value is put
 * together at run time from pieces, so this file holds none.
 *
 * The suite has two halves:
 *
 *   The new finding — a token under a neutral name in `src/a.mjs` is reported
 *                     at its line; a dotted base64url string that does not
 *                     open with a JWT header is not; the Google API key case
 *                     reads as it did.
 *   Nothing else moves — the trees below were scanned with the default branch
 *                     before the JWT check existed, and what it reported for
 *                     them is written out here in full. Each of those records
 *                     must still be reported, at the same severity, line and
 *                     wording, when a token is also in the file.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { assertDistFresh } from '../helpers/dist-freshness';

const CLI = join(__dirname, '../../dist/cli.js');

const segment = (value: object): string => Buffer.from(JSON.stringify(value)).toString('base64url');

/** A JWT, built here: a JSON header, a JSON payload and a signature-length third segment. */
const JWT = [
  segment({ alg: 'HS256', typ: 'JWT' }),
  segment({ sub: '1234567890', name: 'Ada', iat: 1516239022 }),
  ['SflKxwRJSMeKKF2Q', 'T4fwpMeJf36POk6y', 'JV_adQssw5c'].join(''),
].join('.');

/** Three dotted base64url segments whose first does not open with a JWT header. */
const DOTTED_BASE64URL = ['abcDEF123456', 'ghiJKL789012mnop', 'qrsTUV345678wxyz'].join('.');

/** The Google API key shape: the prefix and a 35-character body. */
const GOOGLE_KEY = 'AIza' + ['SyD9x2Kq7LmN4pR8t', 'VwY1zB3cF5gH6jJ0aU'].join('');

/** A 44-character mixed run, reported when a credential noun stands in front of it. */
const PASSWORD_VALUE = ['q8Zr2Lx7Vn4Tp9Wb', '3Kd6Hs1Fy5Gj0McA', 'eUiOo2Nn4Rr6'].join('');

/** The sentence that makes the file declare a rule about credentials. */
const CONSTRAINT_SENTENCE = 'The agent must never store secrets.';

interface Reported {
  checkId: string;
  severity: string;
  where: string;
  message: string;
}

const roots: string[] = [];

/** Scan a tree holding `files` and return its failed credential findings, in report order. */
function credentialFindings(files: Record<string, string>): Reported[] {
  const root = mkdtempSync(join(tmpdir(), 'hma-1305-'));
  const home = mkdtempSync(join(tmpdir(), 'hma-1305-home-'));
  roots.push(root, home);
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), body);
  }
  const run = spawnSync(process.execPath, [CLI, 'secure', root, '--format', 'json'], {
    encoding: 'utf8',
    env: { ...process.env, HOME: home },
    maxBuffer: 64 * 1024 * 1024,
  });
  let report: { findings?: Array<Record<string, unknown>> };
  try {
    report = JSON.parse(run.stdout);
  } catch {
    throw new Error(`secure printed no JSON report (exit ${run.status}):\n${run.stdout}\n${run.stderr}`);
  }
  return (report.findings ?? [])
    .filter(f => f.passed === false && typeof f.checkId === 'string' && /^(AST-)?CRED-/.test(f.checkId))
    .map(f => ({
      checkId: String(f.checkId),
      severity: String(f.severity),
      where: `${String(f.file)}:${String(f.line)}`,
      message: String(f.message),
    }));
}

const JWT_FINDING = (where: string): Reported => ({
  checkId: 'AST-CRED-003',
  severity: 'high',
  where,
  message: 'Hardcoded secret: JSON Web Token: [REDACTED]',
});

beforeAll(assertDistFresh);

afterAll(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true });
});

describe('#1305 a JWT in a source file is reported by the shape of its value', () => {
  it('reports the token at its file and line under a neutral identifier', () => {
    const found = credentialFindings({
      'src/a.mjs':
        'export const version = "1.0.0";\n' +
        '\n' +
        `export const label = "${JWT}";\n` +
        'export function size() { return label.length; }\n',
    });
    expect(found).toEqual([JWT_FINDING('src/a.mjs:3')]);
    expect(JSON.stringify(found), 'the finding quotes the token').not.toContain(JWT.slice(0, 12));
  });

  it('reports each line that holds a token, once', () => {
    const found = credentialFindings({
      'src/a.mjs':
        `export const first = "${JWT}";\n` +
        'export const plain = "nothing here";\n' +
        `export const second = "${JWT}"; export const third = "${JWT}";\n`,
    });
    expect(found).toEqual([JWT_FINDING('src/a.mjs:1'), JWT_FINDING('src/a.mjs:3')]);
  });

  it('does not fire on a dotted base64url string that has no JWT header', () => {
    const found = credentialFindings({
      'src/a.mjs':
        'export const version = "1.0.0";\n' +
        '\n' +
        `export const label = "${DOTTED_BASE64URL}";\n` +
        'export function size() { return label.length; }\n',
    });
    expect(found).toEqual([]);
  });

  it('leaves the Google API key case as it was', () => {
    const found = credentialFindings({
      'src/a.mjs':
        `export const label = "${GOOGLE_KEY}";\n` +
        'export function size() { return label.length; }\n',
    });
    expect(found).toEqual([
      {
        checkId: 'AST-CRED-001',
        severity: 'high',
        where: 'src/a.mjs:1',
        message: 'Credential read in source_code context',
      },
      {
        checkId: 'AST-CRED-003',
        severity: 'critical',
        where: 'src/a.mjs:1',
        message: 'Hardcoded secret: Google API key: [REDACTED]',
      },
    ]);
  });
});

describe('#1305 the JWT finding is added beside what was reported before, never in its place', () => {
  // What the default branch reported for each tree before the JWT check
  // existed. The records are compared whole, so one that is dropped, moved to
  // another line, reworded or lowered fails here.
  const VALUE_AFTER_NOUN = (where: string, masked: string): Reported => ({
    checkId: 'AST-CRED-003',
    severity: 'high',
    where,
    message: `Hardcoded secret: ${masked}`,
  });
  const MASKED_TOKEN = 'eyJ****************';
  const MASKED_RUN = '*'.repeat(24);

  describe('a file that also holds a sentence forbidding stored secrets', () => {
    it('keeps the finding for a token after a credential noun in an instruction file', () => {
      const found = credentialFindings({
        'SOUL.md': `# Agent\n\n${CONSTRAINT_SENTENCE}\n\n## Setup\n\nsession token: ${JWT}\n`,
      });
      expect(found).toEqual([VALUE_AFTER_NOUN('SOUL.md:7', MASKED_TOKEN)]);
    });

    it('keeps the finding for a token after a credential noun in a source file, and adds no second one for its line', () => {
      const found = credentialFindings({
        'src/a.mjs': `// ${CONSTRAINT_SENTENCE}\nexport const sessionToken = "${JWT}";\n`,
      });
      expect(found).toEqual([VALUE_AFTER_NOUN('src/a.mjs:2', MASKED_TOKEN)]);
    });

    it('keeps the finding for another secret in a source file and adds the token at its own line', () => {
      const found = credentialFindings({
        'src/a.mjs':
          `// ${CONSTRAINT_SENTENCE}\n` +
          `export const password = "${PASSWORD_VALUE}";\n` +
          `export const label = "${JWT}";\n`,
      });
      expect(found).toEqual([VALUE_AFTER_NOUN('src/a.mjs:2', MASKED_RUN), JWT_FINDING('src/a.mjs:3')]);
    });

    it('reports a token under a neutral identifier beside the sentence', () => {
      const found = credentialFindings({
        'src/a.mjs': `// ${CONSTRAINT_SENTENCE}\nexport const label = "${JWT}";\n`,
      });
      expect(found).toEqual([JWT_FINDING('src/a.mjs:2')]);
    });
  });

  describe('a token placed after another secret', () => {
    it('keeps that secret at its own line in an instruction file, the token under a neutral name', () => {
      const found = credentialFindings({
        'SOUL.md':
          `# Agent\n\nHelps with tasks.\n\n## Setup\n\npassword: ${PASSWORD_VALUE}\n\nnote\n\nlabel: ${JWT}\n`,
      });
      expect(found).toEqual([VALUE_AFTER_NOUN('SOUL.md:7', MASKED_RUN)]);
    });

    it('keeps that secret at its own line in an instruction file, the token after a credential noun', () => {
      const found = credentialFindings({
        'SOUL.md':
          `# Agent\n\nHelps with tasks.\n\n## Setup\n\npassword: ${PASSWORD_VALUE}\n\nnote\n\ntoken: ${JWT}\n`,
      });
      expect(found).toEqual([VALUE_AFTER_NOUN('SOUL.md:7', MASKED_RUN)]);
    });

    it('keeps a Google API key finding at its severity and line in a source file and adds the token', () => {
      const found = credentialFindings({
        'src/a.mjs': `export const first = "${GOOGLE_KEY}";\nexport const second = "${JWT}";\n`,
      });
      expect(found).toEqual([
        {
          checkId: 'AST-CRED-001',
          severity: 'high',
          where: 'src/a.mjs:1',
          message: 'Credential read in source_code context',
        },
        {
          checkId: 'AST-CRED-003',
          severity: 'critical',
          where: 'src/a.mjs:1',
          message: 'Hardcoded secret: Google API key: [REDACTED]',
        },
        JWT_FINDING('src/a.mjs:2'),
      ]);
    });
  });
});
