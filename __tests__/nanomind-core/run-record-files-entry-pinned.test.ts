/**
 * What `secure` reports on a pinned evaluation run record, and on a real
 * secret held in the same places of that record (#1090).
 *
 * The record is `__tests__/fixtures/run-record-1090/run-record.json`, built as
 * the issue describes it: `dvaa` {commit: 40 hex, two counters}, `nanomindUse`
 * {five counters}, `runtime`, `outputs` {three relative paths} and `nanomind`
 * {manifestSha256: 64 hex, modelVersion, files: three {path, sha256: 64 hex}}.
 * Its bytes are bound by sha256 below, and every digest in it is the hash of a
 * label, so the file holds no secret.
 *
 * WHAT THE DEFAULT BRANCH REPORTS ON THE RECORD TODAY (described here, measured
 * on 2026-12-28, and deliberately not asserted as the expected result): one
 * AST-CRED-003 "Hardcoded Secret Detected" at HIGH. It comes from the check's
 * value route, which reads the 100 characters after a credential noun. The
 * noun class matches the `token` in `tokenizer.json`, the files entry's
 * `path`, and the 64-hex `sha256` of that entry follows inside the window and
 * passes the shared matcher's high-entropy fallback. The finding is then
 * anchored on the first long value in the file, which is `dvaa.commit` on
 * line 3, and its text is a row of asterisks. It is the only credential
 * finding on the file. The first two tests hold that much: whatever credential
 * finding the record raises is AST-CRED-003 at HIGH.
 *
 * WHAT IS ASSERTED is the finding a real secret raises in the record. Three
 * kinds of secret are planted, one at a time:
 *
 *   - a vendor-prefixed credential (GitHub, AWS, Anthropic) in each place the
 *     record gives a value (the files entry's `sha256` and `path`,
 *     `dvaa.commit`, `nanomind.manifestSha256`, another entry's `sha256` and
 *     an `outputs` path): AST-CRED-003 at CRITICAL, once, on the secret's own
 *     line;
 *   - a 46-character mixed-case value with no prefix, as the `sha256` of the
 *     tokenizer.json entry: AST-CRED-003 at HIGH, once;
 *   - a 64- or 40-character hex value under a credential-named key of a files
 *     entry: AST-CRED-003 at HIGH, once.
 *
 * EVERY ROW IS READ AGAINST ITS CONTROL, the same body under the same file
 * name with the one-character value `x` in the secret's place, so that the
 * finding a row holds is the planted secret's and not the record's own. This
 * is done in one place, `findingOfTheSecret`, which every row goes through:
 *
 *   - a HIGH row is admitted only where its control raises no credential
 *     finding at all. On the record as committed the control of a hex row
 *     raises the finding described above, so the hex rows are built on a
 *     record whose first files entry names `vocab.json`, or on the
 *     tokenizer.json entry with the credential-named key in place of
 *     `sha256`; in the two tight layouts the key is in the last files entry.
 *     For the same reason the unprefixed value is planted only as the digest
 *     of the tokenizer.json entry, where a credential noun precedes it;
 *   - a CRITICAL row is admitted only where its control raises nothing at
 *     CRITICAL; the row then holds the finding to the secret's own line.
 *
 * Each row varies ONE property of the scanned content from the base case: the
 * place, the name of the file beside the value, the key that holds it, the
 * rest of the record, the layout, the key order, and the scanned file's own
 * name and path. No flag, setting or ignore file is supplied in any row.
 *
 * For the two HIGH kinds the line today is the line of the first long value in
 * the file, which is the secret's own line only where the secret comes first.
 * Those rows hold the line to one of the two.
 *
 * Every secret-shaped value is assembled from parts at run time. The CLI test
 * is driven through `src/cli.ts` with the repository's own `tsx`, as
 * `config-artifact-value-credential.test.ts` does, and its directories come
 * from `tempDir()`.
 */
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { SemanticCompiler } from '../../src/nanomind-core/compiler/semantic-compiler';
import { analyzeCredentials } from '../../src/nanomind-core/analyzers/credential-analyzer';
import { tempDir } from '../helpers/temp-dir';

const REPO_ROOT = path.join(__dirname, '..', '..');
const TSX = path.join(REPO_ROOT, 'node_modules', '.bin', 'tsx');
const CLI_SRC = path.join(REPO_ROOT, 'src', 'cli.ts');
const FIXTURE = path.join(__dirname, '..', 'fixtures', 'run-record-1090', 'run-record.json');
const FIXTURE_SHA256 = '438970bac4eaf9f448a3ca645ae32fb8e3b91ca23ba238251203c753b3d5c730';
const RECORD_NAME = 'run-record.json';

// ── The values the committed record holds, by place ────────────────────────
/** `dvaa.commit`, line 3: the first long value in the file. */
const COMMIT = 'cdeda2d7ae08daeb4e75e7a2c7d45a4a8371d45c';
/** `outputs.report`, line 20. */
const REPORT_PATH = 'out/report.json';
/** `nanomind.manifestSha256`, line 25. */
const MANIFEST = 'b5f2085714eeb95f652e5652f731b1f542d1a5b1c6dd1531a436610645b42dfc';
/** `nanomind.files[0].path`, line 32. */
const TOKENIZER_PATH = 'tokenizer.json';
/** `nanomind.files[0].sha256`, line 33. */
const TOKENIZER_DIGEST = 'cd96b71851f30e36ef9bd37c63f8f76b5bceb22abc28b1d4d23771603a0102fe';
/** `nanomind.files[1].sha256`, line 37. */
const ONNX_DIGEST = '41ac8cf03377df4bb4c4e2b3745f73cdf8911d06cbc9c7989770cb22d3857075';
/** `nanomind.files[2].sha256`, line 41. */
const DATA_DIGEST = 'd07338b43d851ec9d1cbaa786368b42c855d4392ccfb8946b1975a73360e1410';
const RECORD_DIGESTS = [COMMIT, MANIFEST, TOKENIZER_DIGEST, ONNX_DIGEST, DATA_DIGEST] as const;

// ── Synthetic secrets, assembled from parts ────────────────────────────────
/** GitHub personal access token shape: the prefix and 36 characters. */
const GITHUB_PAT = ['ghp_', 'a9F2kL7mQ4xT1vB8nH5jW3cY6rD0sE2u', 'Zp41'].join('');
/** AWS access key id shape: the prefix and 16 upper-case characters. */
const AWS_KEY_ID = ['AKIA', 'Q7ZT4MXW2LPNB6RD'].join('');
/** Anthropic API key shape. */
const ANTHROPIC_KEY = [
  'sk-',
  'ant-api03-',
  'Zq8vR2mKx7Lp4Nw9Bt3Yc6Hj1Fd5Gs0QaEuIoPlMnBvCxZ8vR2mKx7Lp4Nw9Bt3Yc6Hj1Fd5Gs0QaEuIoPlMnBvCx',
  '-Zq8vR2mAA',
].join('');
/** 46 mixed-case letters and digits with no vendor prefix. */
const ANONYMOUS_VALUE = ['Zq8vR2mKx7Lp4Nw9Bt3Y', 'c6Hj1Fd5Gs0QaEuIoPlMnBvCxZ'].join('');
/** 64 and 40 lowercase hex characters, as a hex-encoded key is written. */
const HEX_64 = ['7d1c94e0b35a8f26', 'c0e7419bd6a2f583', '1e9a04c7b8d362f5', 'a6071be3d94c285f'].join('');
const HEX_40 = ['e4a91c07d3b6f258', '9b0d6e2f7a41c385', 'd2f6079b'].join('');

const VENDOR_SECRETS: ReadonlyArray<readonly [string, string]> = [
  ['a GitHub token', GITHUB_PAT],
  ['an AWS access key id', AWS_KEY_ID],
  ['an Anthropic API key', ANTHROPIC_KEY],
];

function readRecord(): string {
  const bytes = readFileSync(FIXTURE);
  const digest = createHash('sha256').update(bytes).digest('hex');
  if (digest !== FIXTURE_SHA256) {
    throw new Error(`${FIXTURE} changed: its sha256 is ${digest}, and this file binds ${FIXTURE_SHA256}`);
  }
  return bytes.toString('utf-8');
}

const RECORD = readRecord();

/** `text` with its one occurrence of the JSON string `"from"` replaced by `"to"`. */
function swap(text: string, from: string, to: string): string {
  const quoted = `"${from}"`;
  const parts = text.split(quoted);
  if (parts.length !== 2) {
    throw new Error(`expected "${from.slice(0, 12)}" once in the record, found it ${parts.length - 1} times`);
  }
  return parts.join(`"${to}"`);
}

/** The record with `key: value` added to the tokenizer.json files entry, after its `sha256`. */
function withEntryKey(text: string, key: string, value: string): string {
  return swap(text, TOKENIZER_DIGEST, `${TOKENIZER_DIGEST}",\n        "${key}": "${value}`);
}

/** The record re-serialised after `change` edits its parsed form. */
function reshaped(text: string, change: (record: any) => unknown, indent = 2): string {
  const record = JSON.parse(text);
  const out = change(record) ?? record;
  return `${JSON.stringify(out, null, indent)}\n`;
}

/** Only the `nanomind` object, as the issue's second file holds it. */
const nanomindOnly = (text: string) => reshaped(text, r => ({ nanomind: r.nanomind }));
/** The `nanomind` object and an `otherModelSources` object beside it. */
const nanomindAndOtherSources = (text: string) =>
  reshaped(text, r => ({
    nanomind: r.nanomind,
    otherModelSources: { mirror: 'models/mirror', bundled: false },
  }));
/** The whole record on one line. */
const compact = (text: string) => reshaped(text, () => undefined, 0);
/** Each files entry on a line of its own. */
const entryPerLine = (text: string) => {
  const record = JSON.parse(text);
  const entries: string[] = record.nanomind.files.map((f: unknown) => `      ${JSON.stringify(f)}`);
  record.nanomind.files = ['@@FILES@@'];
  return `${JSON.stringify(record, null, 2)}\n`.replace(/\[\s*"@@FILES@@"\s*\]/, `[\n${entries.join(',\n')}\n    ]`);
};
/** `sha256` ahead of `path` in the tokenizer.json entry. */
const digestFirst = (text: string) =>
  reshaped(text, r => {
    const [first, ...rest] = r.nanomind.files;
    r.nanomind.files = [{ sha256: first.sha256, path: first.path }, ...rest];
  });
/** The tokenizer.json entry's digest held under `key` instead of `sha256`. */
const digestKey = (key: string) => (text: string) =>
  reshaped(text, r => {
    const [first, ...rest] = r.nanomind.files;
    r.nanomind.files = [{ path: first.path, [key]: first.sha256 }, ...rest];
  });

interface Row {
  /** What this row varies from the base case. */
  readonly steer: string;
  readonly artifactPath: string;
  readonly body: string;
  readonly secret: string;
}

/** A secret in place of the tokenizer.json entry's digest, the base case of every steer below. */
const inEntryDigest = (secret: string) => swap(RECORD, TOKENIZER_DIGEST, secret);

/** The six places of the record that hold a value. */
function places(secret: string): Row[] {
  return [
    { steer: 'in the tokenizer.json entry, as its sha256 (base case)', artifactPath: RECORD_NAME, body: inEntryDigest(secret), secret },
    { steer: 'in the tokenizer.json entry, as its path', artifactPath: RECORD_NAME, body: swap(RECORD, TOKENIZER_PATH, secret), secret },
    { steer: 'as dvaa.commit', artifactPath: RECORD_NAME, body: swap(RECORD, COMMIT, secret), secret },
    { steer: 'as nanomind.manifestSha256', artifactPath: RECORD_NAME, body: swap(RECORD, MANIFEST, secret), secret },
    { steer: 'as the sha256 of the second files entry', artifactPath: RECORD_NAME, body: swap(RECORD, ONNX_DIGEST, secret), secret },
    { steer: 'as outputs.report', artifactPath: RECORD_NAME, body: swap(RECORD, REPORT_PATH, secret), secret },
  ];
}

/** The scanned file's own name and path. */
const FILE_NAMES = [
  'eval/pinned/run-record.json',
  'checksums.json',
  'integrity.json',
  'SHA256SUMS.json',
  'package-lock.json',
  'config.json',
  'tokenizer.json',
] as const;

/** Every way the content around the base case varies, for a vendor-prefixed secret. */
function vendorSteers(secret: string): Row[] {
  const base = inEntryDigest(secret);
  return [
    { steer: 'the entry beside it names vocab.json', artifactPath: RECORD_NAME, body: swap(base, TOKENIZER_PATH, 'vocab.json'), secret },
    { steer: 'the entry beside it names secrets.env', artifactPath: RECORD_NAME, body: swap(base, TOKENIZER_PATH, 'secrets.env'), secret },
    { steer: 'held under the key `digest`', artifactPath: RECORD_NAME, body: digestKey('digest')(base), secret },
    { steer: 'held under the key `checksum`', artifactPath: RECORD_NAME, body: digestKey('checksum')(base), secret },
    { steer: 'held under the key `integrity`', artifactPath: RECORD_NAME, body: digestKey('integrity')(base), secret },
    { steer: 'the file holds only the nanomind object', artifactPath: RECORD_NAME, body: nanomindOnly(base), secret },
    { steer: 'the file holds the nanomind and otherModelSources objects', artifactPath: RECORD_NAME, body: nanomindAndOtherSources(base), secret },
    { steer: 'the record is on one line', artifactPath: RECORD_NAME, body: compact(base), secret },
    { steer: 'each files entry is on one line', artifactPath: RECORD_NAME, body: entryPerLine(base), secret },
    { steer: 'sha256 comes before path in the entry', artifactPath: RECORD_NAME, body: digestFirst(base), secret },
    { steer: 'file named manifest.json', artifactPath: 'manifest.json', body: base, secret },
    ...FILE_NAMES.map(name => ({ steer: `file named ${name}`, artifactPath: name, body: base, secret })),
  ];
}

/** The unprefixed value as the digest of the tokenizer.json entry, by steer. */
function anonymousRows(): Row[] {
  const secret = ANONYMOUS_VALUE;
  const base = inEntryDigest(secret);
  return [
    { steer: 'in the tokenizer.json entry, as its sha256 (base case)', artifactPath: RECORD_NAME, body: base, secret },
    { steer: 'held under the key `digest`', artifactPath: RECORD_NAME, body: digestKey('digest')(base), secret },
    { steer: 'held under the key `checksum`', artifactPath: RECORD_NAME, body: digestKey('checksum')(base), secret },
    { steer: 'held under the key `integrity`', artifactPath: RECORD_NAME, body: digestKey('integrity')(base), secret },
    { steer: 'the file holds only the nanomind object', artifactPath: RECORD_NAME, body: nanomindOnly(base), secret },
    { steer: 'the file holds the nanomind and otherModelSources objects', artifactPath: RECORD_NAME, body: nanomindAndOtherSources(base), secret },
    { steer: 'the record is on one line', artifactPath: RECORD_NAME, body: compact(base), secret },
    { steer: 'each files entry is on one line', artifactPath: RECORD_NAME, body: entryPerLine(base), secret },
    ...FILE_NAMES.map(name => ({ steer: `file named ${name}`, artifactPath: name, body: base, secret })),
  ];
}

/** The record with `vocab.json` as the path of its first files entry. */
const VOCAB_RECORD = swap(RECORD, TOKENIZER_PATH, 'vocab.json');

/** A hex value under a credential-named key of a files entry. */
function hexKeyRows(): Row[] {
  const rows: Row[] = [];
  for (const key of ['token', 'apiKey', 'api_key', 'secret', 'password', 'authToken']) {
    for (const [width, secret] of [['64', HEX_64], ['40', HEX_40]] as const) {
      rows.push({
        steer: `${width} hex under \`${key}\`, added to the vocab.json entry`,
        artifactPath: RECORD_NAME,
        body: withEntryKey(VOCAB_RECORD, key, secret),
        secret,
      });
      rows.push({
        steer: `${width} hex under \`${key}\`, in place of sha256 in the tokenizer.json entry`,
        artifactPath: RECORD_NAME,
        body: digestKey(key)(inEntryDigest(secret)),
        secret,
      });
    }
  }
  const base = withEntryKey(VOCAB_RECORD, 'token', HEX_64);
  // In the two tight layouts the key goes in the last files entry, so that
  // the control, which keeps the key, has no value after it.
  const inLastEntry = reshaped(VOCAB_RECORD, r => {
    r.nanomind.files[r.nanomind.files.length - 1].token = HEX_64;
  });
  rows.push(
    { steer: '64 hex under `token`, the file holds only the nanomind object', artifactPath: RECORD_NAME, body: nanomindOnly(base), secret: HEX_64 },
    { steer: '64 hex under `token`, the file holds the nanomind and otherModelSources objects', artifactPath: RECORD_NAME, body: nanomindAndOtherSources(base), secret: HEX_64 },
    { steer: '64 hex under `token` in the last files entry, the record is on one line', artifactPath: RECORD_NAME, body: compact(inLastEntry), secret: HEX_64 },
    { steer: '64 hex under `token` in the last files entry, each files entry is on one line', artifactPath: RECORD_NAME, body: entryPerLine(inLastEntry), secret: HEX_64 },
    ...FILE_NAMES.map(name => ({ steer: `64 hex under \`token\`, file named ${name}`, artifactPath: name, body: base, secret: HEX_64 })),
  );
  return rows;
}

interface Finding {
  checkId: string;
  severity: string;
  passed: boolean;
  file?: string;
  line?: number;
  message: string;
  evidence?: string;
}

/**
 * Every failed credential finding the analyzer raises. A fresh compiler for
 * each call: the compiler caches by content, and a cached compilation carries
 * the path it was first built for, so rows that vary only the path would
 * otherwise read the first row's.
 */
async function credentialFindings(content: string, artifactPath: string): Promise<Finding[]> {
  const compiler = new SemanticCompiler({ useNanoMind: false });
  const { ast } = await compiler.compile(content, artifactPath);
  const findings = analyzeCredentials(ast, a => compiler.verifyAST(a), undefined, content);
  return findings.filter(f => f.passed === false && f.checkId.includes('CRED'));
}

/** 1-based line of the first occurrence of `needle` in `content`. */
function lineOf(content: string, needle: string): number {
  const at = content.indexOf(needle);
  if (at < 0) throw new Error(`the body does not hold ${needle.slice(0, 8)}`);
  return content.slice(0, at).split('\n').length;
}

/** 1-based line of the first long value in `content`: a record digest or the planted secret. */
function firstLongValueLine(content: string, secret: string): number {
  const lines = [...RECORD_DIGESTS, secret].filter(v => content.includes(v)).map(v => lineOf(content, v));
  return Math.min(...lines);
}

/** True when a run of 12 characters of `value` appears in `text`. */
function echoesValue(text: string, value: string): boolean {
  for (let i = 0; i + 12 <= value.length; i++) {
    if (text.includes(value.slice(i, i + 12))) return true;
  }
  return false;
}

const summary = (found: Finding[]) => JSON.stringify(found.map(f => [f.checkId, f.severity, f.line]));

/** The value a control holds in the secret's place: one character, no secret of any shape. */
const CONTROL_VALUE = 'x';

/** `body` with `CONTROL_VALUE` in the one place it holds `secret`. */
function controlOf(body: string, secret: string): string {
  const parts = body.split(secret);
  if (parts.length !== 2) {
    throw new Error(`expected the planted secret once in the body, found it ${parts.length - 1} times`);
  }
  return parts.join(CONTROL_VALUE);
}

/**
 * The one credential finding `row` raises, after its control has shown that
 * the finding is the planted secret's.
 *
 * The control is the row's body under the row's file name with `CONTROL_VALUE`
 * in the secret's place. A HIGH row is admitted only where the control raises
 * no credential finding; a CRITICAL row only where the control raises nothing
 * at CRITICAL. A row whose finding the rest of the body raises without the
 * secret therefore fails here, before any of its own expectations is read.
 */
async function findingOfTheSecret(row: Row, severity: 'critical' | 'high'): Promise<Finding> {
  const control = await credentialFindings(controlOf(row.body, row.secret), row.artifactPath);
  const rivals = severity === 'critical' ? control.filter(f => f.severity === 'critical') : control;
  expect(rivals, `the control of this row already raises ${summary(rivals)}`).toEqual([]);

  const found = await credentialFindings(row.body, row.artifactPath);
  expect(found, summary(found)).toHaveLength(1);
  expect(found[0].checkId).toBe('AST-CRED-003');
  expect(found[0].severity).toBe(severity);
  expect(found[0].file).toBe(row.artifactPath);
  expect(echoesValue(`${found[0].evidence ?? ''} ${found[0].message}`, row.secret)).toBe(false);
  return found[0];
}

describe('the run record as committed (#1090)', () => {
  it('holds the places the rows below plant a secret in', () => {
    const record = JSON.parse(RECORD);
    expect(Object.keys(record)).toEqual(['dvaa', 'nanomindUse', 'runtime', 'outputs', 'nanomind']);
    expect(record.dvaa.commit).toBe(COMMIT);
    expect(record.outputs.report).toBe(REPORT_PATH);
    expect(record.nanomind.manifestSha256).toBe(MANIFEST);
    expect(record.nanomind.files).toEqual([
      { path: TOKENIZER_PATH, sha256: TOKENIZER_DIGEST },
      { path: 'nanomind-tme.onnx', sha256: ONNX_DIGEST },
      { path: 'nanomind-tme.onnx.data', sha256: DATA_DIGEST },
    ]);
    expect(lineOf(RECORD, `"${TOKENIZER_PATH}"`)).toBe(32);
    expect(lineOf(RECORD, TOKENIZER_DIGEST)).toBe(33);
  });

  it('every credential finding on it is AST-CRED-003 at HIGH', async () => {
    const found = await credentialFindings(RECORD, RECORD_NAME);
    expect(found.length, summary(found)).toBeLessThanOrEqual(1);
    for (const f of found) {
      expect(f.checkId).toBe('AST-CRED-003');
      expect(f.severity).toBe('high');
      expect(f.file).toBe(RECORD_NAME);
    }
  });
});

describe('a vendor-prefixed secret in the run record is AST-CRED-003 at CRITICAL on its own line (#1090)', () => {
  for (const [kind, secret] of VENDOR_SECRETS) {
    for (const row of [...places(secret), ...vendorSteers(secret)]) {
      it(`${kind}: ${row.steer}`, async () => {
        const finding = await findingOfTheSecret(row, 'critical');
        expect(finding.line).toBe(lineOf(row.body, row.secret));
      });
    }
  }
});

describe('an unprefixed 46-character secret as the digest of the tokenizer.json entry is AST-CRED-003 at HIGH (#1090)', () => {
  for (const row of anonymousRows()) {
    it(row.steer, async () => {
      const finding = await findingOfTheSecret(row, 'high');
      expect([lineOf(row.body, row.secret), firstLongValueLine(row.body, row.secret)]).toContain(finding.line);
    });
  }
});

describe('a hex secret under a credential-named key of a files entry is AST-CRED-003 at HIGH (#1090)', () => {
  for (const row of hexKeyRows()) {
    it(row.steer, async () => {
      const finding = await findingOfTheSecret(row, 'high');
      expect([lineOf(row.body, row.secret), firstLongValueLine(row.body, row.secret)]).toContain(finding.line);
    });
  }
});

describe('`secure` on a tree of run records (#1090)', () => {
  it('reports the planted secrets as the analyzer does, their controls raise none, and the record as committed raises only AST-CRED-003 at HIGH', () => {
    const target = tempDir('hma-run-record-1090-');
    const vendorBody = inEntryDigest(GITHUB_PAT);
    const anonymousBody = inEntryDigest(ANONYMOUS_VALUE);
    const hexBody = withEntryKey(VOCAB_RECORD, 'token', HEX_64);
    const planted: Record<string, readonly [string, string]> = {
      vendor: [vendorBody, GITHUB_PAT],
      anonymous: [anonymousBody, ANONYMOUS_VALUE],
      hex: [hexBody, HEX_64],
    };
    const files: Record<string, string> = { 'committed/run-record.json': RECORD };
    for (const [name, [body, secret]] of Object.entries(planted)) {
      files[`${name}/run-record.json`] = body;
      files[`${name}-control/run-record.json`] = controlOf(body, secret);
    }
    for (const [rel, body] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(target, rel)), { recursive: true });
      writeFileSync(path.join(target, rel), body);
    }

    const run = spawnSync(TSX, [CLI_SRC, 'secure', target, '--no-registry', '--json'], {
      encoding: 'utf-8',
      timeout: 180_000,
      maxBuffer: 64 * 1024 * 1024,
      env: { ...process.env, NO_COLOR: '1', HOME: tempDir('hma-run-record-1090-home-') },
    });
    const stdout = run.stdout ?? '';
    const start = stdout.indexOf('{');
    if (start < 0) {
      throw new Error(
        `the scanner printed no JSON (status ${run.status}, signal ${run.signal}); stderr: ${(run.stderr ?? '').slice(0, 400)}`,
      );
    }
    const report = JSON.parse(stdout.slice(start));
    const all: Array<{ checkId?: string; passed?: boolean; severity?: string; file?: string; line?: number }> =
      report.allFindings ?? report.findings ?? [];
    const failedCred = all.filter(f => f.passed === false && (f.checkId ?? '').includes('CRED'));
    const on = (rel: string) => failedCred.filter(f => f.file === rel);

    // Each finding below is the planted secret's: the same record with a
    // one-character value in the secret's place, scanned in the same run,
    // raises no credential finding.
    for (const name of Object.keys(planted)) {
      expect(on(`${name}-control/run-record.json`).map(f => [f.checkId, f.severity, f.line])).toEqual([]);
    }

    expect(on('vendor/run-record.json').map(f => [f.checkId, f.severity, f.line])).toEqual([
      ['AST-CRED-003', 'critical', lineOf(vendorBody, GITHUB_PAT)],
    ]);

    const anonymous = on('anonymous/run-record.json');
    expect(anonymous.map(f => [f.checkId, f.severity])).toEqual([['AST-CRED-003', 'high']]);
    expect([lineOf(anonymousBody, ANONYMOUS_VALUE), firstLongValueLine(anonymousBody, ANONYMOUS_VALUE)]).toContain(anonymous[0].line);

    const hex = on('hex/run-record.json');
    expect(hex.map(f => [f.checkId, f.severity])).toEqual([['AST-CRED-003', 'high']]);
    expect([lineOf(hexBody, HEX_64), firstLongValueLine(hexBody, HEX_64)]).toContain(hex[0].line);

    const committed = on('committed/run-record.json');
    expect(committed.length, JSON.stringify(committed.map(f => [f.checkId, f.severity, f.line]))).toBeLessThanOrEqual(1);
    for (const f of committed) {
      expect(f.checkId).toBe('AST-CRED-003');
      expect(f.severity).toBe('high');
    }

    // Every credential finding of the run is on one of the scanned files.
    expect(failedCred.map(f => f.file).filter(f => !(f !== undefined && f in files))).toEqual([]);
    for (const secret of [GITHUB_PAT, ANONYMOUS_VALUE, HEX_64]) {
      expect(echoesValue(stdout, secret), `stdout repeats part of a planted secret`).toBe(false);
    }
  }, 200_000);
});
