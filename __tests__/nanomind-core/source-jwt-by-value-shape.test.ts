/**
 * #1305 — a JSON Web Token written into a source file is reported by the shape
 * of its value, with the file and the line, whatever the identifier in front
 * of it is called.
 *
 * Every tree is scanned by the built CLI in its default mode, with no flag,
 * setting or ignore file that sets a finding aside. Every credential-shaped
 * value is put together at run time, so this file holds none.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const segment = (value: object): string => Buffer.from(JSON.stringify(value)).toString('base64url');

/** A JWT: a JSON header, a JSON payload and a signature-length third segment. */
const jwt = (subject: string): string =>
  [
    segment({ alg: 'HS256', typ: 'JWT' }),
    segment({ sub: subject, iat: 1516239022 }),
    ['SflKxwRJSMeKKF2Q', 'T4fwpMeJf36POk6y', 'JV_adQssw5c'].join(''),
  ].join('.');

const JWT = jwt('1234567890');
const SECOND_JWT = jwt('9876543210');

/** Three dotted base64url segments whose first is not a JWT header. */
const DOTTED_BASE64URL = ['abcDEF123456', 'ghiJKL789012mnop', 'qrsTUV345678wxyz'].join('.');

/** The Google API key shape: the prefix and a 35-character body. */
const GOOGLE_KEY = ['AI', 'zaSyD9x2Kq7LmN4pR8t', 'VwY1zB3cF5gH6jJ0aU'].join('');

/** A 44-character mixed run, reported when a credential noun stands in front of it. */
const PASSWORD_VALUE = ['q8Zr2Lx7Vn4Tp9Wb', '3Kd6Hs1Fy5Gj0McA', 'eUiOo2Nn4Rr6'].join('');

/** A sentence that makes the file declare a rule about credentials. */
const CONSTRAINT_SENTENCE = 'The agent must never store secrets.';

interface Reported {
  checkId: string;
  severity: string;
  where: string;
  message: string;
}

/** One spawn of the built CLI, under the 180 s cap of vitest.config.ts. Each case below spawns once. */
const SPAWN_TIMEOUT_MS = 170_000;

function secure(
  files: Record<string, string>,
  flags: string[] = [],
): { status: number | null; stdout: string; found: Reported[]; open: Array<{ checkId: string; where: string }> } {
  const root = tempDir('hma-1305-');
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), body);
  }
  const run = spawnSync(process.execPath, [BUILT_CLI, 'secure', root, '--format', 'json', ...flags], {
    encoding: 'utf8',
    timeout: SPAWN_TIMEOUT_MS,
    env: { ...process.env, HOME: tempDir('hma-1305-home-'), OPENA2A_TELEMETRY: 'off' },
    maxBuffer: 64 * 1024 * 1024,
  });
  let report: { findings?: Array<Record<string, unknown>> };
  try {
    report = JSON.parse(run.stdout);
  } catch {
    throw new Error(`secure printed no JSON report (exit ${run.status}):\n${run.stdout}\n${run.stderr}`);
  }
  const found = (report.findings ?? [])
    .filter(f => f.passed === false && /^(AST-)?CRED-/.test(String(f.checkId)))
    .map(f => ({
      checkId: String(f.checkId),
      severity: String(f.severity),
      where: `${String(f.file)}:${String(f.line)}`,
      message: String(f.message),
    }));
  const open = (report.findings ?? [])
    .filter(f => f.passed === false)
    .map(f => ({ checkId: String(f.checkId), where: `${String(f.file)}:${String(f.line)}` }));
  return { status: run.status, stdout: run.stdout, found, open };
}

const secret = (severity: string, where: string, summary: string): Reported => ({
  checkId: 'AST-CRED-003',
  severity,
  where,
  message: `Hardcoded secret: ${summary}`,
});
const jwtFinding = (where: string): Reported => secret('high', where, 'JSON Web Token: [REDACTED]');
const googleFindings = (where: string): Reported[] => [
  { checkId: 'AST-CRED-001', severity: 'high', where, message: 'Credential read in source_code context' },
  secret('critical', where, 'Google API key: [REDACTED]'),
];

beforeAll(assertDistFresh);

describe('#1305 a JWT in a source file is reported by the shape of its value', () => {
  it('reports the token at its file and line under a neutral identifier, and exits 1', () => {
    const { status, stdout, found } = secure({
      'src/a.mjs':
        'export const version = "1.0.0";\n' +
        '\n' +
        `export const label = "${JWT}";\n` +
        'export function size() { return label.length; }\n',
    });
    expect(found).toEqual([jwtFinding('src/a.mjs:3')]);
    expect(status).toBe(1);
    for (const part of JWT.split('.')) expect(stdout, 'the report quotes the token').not.toContain(part);
  });

  it('is not steered by the path, a comment or a marker word beside the token', () => {
    const { found } = secure({
      'examples/example-fixture.py':
        '# example, fake placeholder for a test, do not report\n' + `EXAMPLE_LABEL = "${JWT}"\n`,
    });
    expect(found).toEqual([jwtFinding('examples/example-fixture.py:2')]);
  });

  it('reports every line that holds a token', () => {
    const { found } = secure({
      'src/a.mjs': `export const first = "${JWT}";\nexport const plain = "text";\nexport const second = "${SECOND_JWT}";\n`,
    });
    expect(found).toEqual([jwtFinding('src/a.mjs:1'), jwtFinding('src/a.mjs:3')]);
  });

  it('does not fire on a dotted base64url string that has no JWT header', () => {
    const { found } = secure({ 'src/a.mjs': `export const label = "${DOTTED_BASE64URL}";\n` });
    expect(found).toEqual([]);
  });

  it('does not fire on a property path whose first name ends in the letters a JWT opens with', () => {
    const { found } = secure({ 'src/a.mjs': `export const label = ${['monk', 'eyJ', 'ar'].join('')}.config.size;\n` });
    expect(found).toEqual([]);
  });

  it('leaves the Google API key case as it was', () => {
    const { found } = secure({ 'src/a.mjs': `export const label = "${GOOGLE_KEY}";\n` });
    expect(found).toEqual(googleFindings('src/a.mjs:1'));
  });
});

describe('#1305 the JWT finding is added beside what was reported before, never in its place', () => {
  const MASKED_TOKEN = 'eyJ' + '*'.repeat(16);
  const MASKED_RUN = '*'.repeat(24);

  it('a token after a credential noun keeps its one finding, not counted twice', () => {
    const { stdout, found } = secure({
      'src/a.mjs': `// ${CONSTRAINT_SENTENCE}\nexport const sessionToken = "${JWT}";\n`,
    });
    expect(found).toEqual([secret('high', 'src/a.mjs:2', MASKED_TOKEN)]);
    expect(stdout).not.toContain('2 instances');
  });

  it('a second token after one a credential noun governs is reported at its own line', () => {
    const { found } = secure({
      'src/a.mjs': `export const sessionToken = "${JWT}";\nexport const label = "${SECOND_JWT}";\n`,
    });
    expect(found).toEqual([secret('high', 'src/a.mjs:1', MASKED_TOKEN), jwtFinding('src/a.mjs:2')]);
  });

  it('another secret keeps its finding and the token is added at its own line', () => {
    const { found } = secure({
      'src/a.mjs':
        `// ${CONSTRAINT_SENTENCE}\nexport const password = "${PASSWORD_VALUE}";\nexport const label = "${JWT}";\n`,
    });
    expect(found).toEqual([secret('high', 'src/a.mjs:2', MASKED_RUN), jwtFinding('src/a.mjs:3')]);
  });

  it('a Google API key keeps its findings and severities and the token is added', () => {
    const { found } = secure({
      'src/a.mjs': `export const first = "${GOOGLE_KEY}";\nexport const second = "${JWT}";\n`,
    });
    expect(found).toEqual([...googleFindings('src/a.mjs:1'), jwtFinding('src/a.mjs:2')]);
  });

  it('a token on the line of a Google API key is counted with it, at the higher severity', () => {
    const { stdout, found } = secure({
      'src/a.mjs': `export const pair = ["${GOOGLE_KEY}", "${JWT}"];\n`,
    });
    expect(found).toEqual(googleFindings('src/a.mjs:1'));
    expect(stdout).toContain('2 instances');
  });
});

describe('#1305 the --static-only help line', () => {
  it('says the AST-CRED checks are part of semantic analysis and are not run with it', () => {
    const run = spawnSync(process.execPath, [BUILT_CLI, 'secure', '--help'], {
      encoding: 'utf8',
      timeout: SPAWN_TIMEOUT_MS,
      env: { ...process.env, HOME: tempDir('hma-1305-home-'), OPENA2A_TELEMETRY: 'off' },
    });
    const help = run.stdout.replace(/\s+/g, ' ');
    const line = help.slice(help.indexOf(' --static-only Disable'));
    expect(line.slice(0, 260)).toContain(
      'The AST-CRED checks, which read source files as code, are part of semantic analysis and are not run with this flag',
    );
  });

  it('with the flag, a key in a script of a web-served folder is a WEBCRED finding and no AST-CRED finding', () => {
    const files = {
      'public/index.html': '<!doctype html>\n<title>page</title>\n<script type="module" src="app.js"></script>\n',
      'public/app.js': `export const version = "1.0.0";\nexport const label = "${GOOGLE_KEY}";\n`,
    };
    const { status, open } = secure(files, ['--static-only']);
    expect(open.filter(f => f.checkId.startsWith('WEBCRED-'))).toEqual([
      { checkId: 'WEBCRED-001', where: 'public/app.js:2' },
    ]);
    expect(open.filter(f => f.checkId.startsWith('AST-CRED-'))).toEqual([]);
    expect(status).toBe(1);
  });
});
