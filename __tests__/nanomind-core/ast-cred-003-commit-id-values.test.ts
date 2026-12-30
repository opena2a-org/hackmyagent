/**
 * AST-CRED-003 on a 40- or 64-character hex value under a `commit` or `sha`
 * key, as an OASB run record carries `oasb.commit` (opena2a-org/oasb #119).
 *
 * These rows record what the default branch reports today, with no flag, no
 * setting and no ignore file of the person running the scan: one HIGH
 * AST-CRED-003 at the value's line. Every row varies one thing the scanned
 * content controls (the key's spelling, its path, the value's length and
 * case, a describing field beside it, the file's format and name) and
 * expects the same finding. A real token under the same key stays CRITICAL.
 *
 * The run record is COMMITTED at `__tests__/fixtures/ast-cred-003-commit-ids/`
 * and bound by sha256 below: the bytes are the contract. The hex values are
 * synthetic and match no provider-token shape.
 *
 * The CLI row is driven through `src/cli.ts` with the repo's own `tsx`, not
 * the compiled binary, for the reason `config-artifact-value-credential.test.ts`
 * documents: a spawn suite gated on the built entry can silently skip.
 */
import { describe, it, expect, beforeAll } from 'vitest';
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
const FIXTURE_PATH = path.join(__dirname, '..', 'fixtures', 'ast-cred-003-commit-ids', 'run-record.json');
const FIXTURE_SHA256 = '39f5fe52dedc841fc5eef06887a8ff23e70c81395bcd4cfc47326424f9b39998';
const RUN_RECORD = readFileSync(FIXTURE_PATH, 'utf-8');

/** The fixture's `oasb.commit` value: 40 synthetic hex characters. */
const HEX40 = '3f9a1c7e5b2d8f4061a9c3e7b5d1f8a2c4e6b0d9';
/** 64 synthetic hex characters, the length of a SHA-256 commit id. */
const HEX64 = 'a7c3e9f1b5d2084c6e1a9f3b7d5c2e8f0a4b6c1d9e3f7a5b2c8d0e4f6a1b3c9d';
/** GitHub PAT shape, assembled from parts so no source line spells it. */
const GHP_PAT = ['ghp_', 'a9F2kL7mQ4xT1vB8nH5jW3cY6rD0sE2u', 'Zp41'].join('');
/** The fixture's key line, as committed. */
const COMMIT_LINE = `"commit": "${HEX40}"`;

const compiler = new SemanticCompiler({ useNanoMind: false });

interface Row {
  severity: string;
  line: number | undefined;
}

/** Every AST-CRED-003 the analyzer emits for `content` at `artifactPath`. */
async function cred003(content: string, artifactPath: string): Promise<Row[]> {
  const { ast } = await compiler.compile(content, artifactPath);
  return analyzeCredentials(ast, (a) => compiler.verifyAST(a), undefined, content)
    .filter((f) => f.checkId === 'AST-CRED-003')
    .map((f) => ({ severity: f.severity, line: f.line }));
}

/** 1-based line of the first line of `content` that contains `needle`. */
function lineOf(content: string, needle: string): number {
  const idx = content.split('\n').findIndex((l) => l.includes(needle));
  if (idx < 0) throw new Error(`no line contains ${needle}`);
  return idx + 1;
}

/** The fixture with its `oasb.commit` key line replaced by `key: value`. */
function withKey(key: string, value: string): string {
  const out = RUN_RECORD.replace(COMMIT_LINE, `"${key}": "${value}"`);
  if (out === RUN_RECORD) throw new Error('the fixture no longer carries its commit line');
  return out;
}

describe('the committed run record', () => {
  it('is the bound bytes, with a 40-hex oasb.commit on line 6', () => {
    expect(createHash('sha256').update(RUN_RECORD).digest('hex')).toBe(FIXTURE_SHA256);
    const record = JSON.parse(RUN_RECORD) as { oasb: { commit: string } };
    expect(record.oasb.commit).toBe(HEX40);
    expect(lineOf(RUN_RECORD, HEX40)).toBe(6);
  });

  it('reports one HIGH AST-CRED-003 at the oasb.commit line, under any file name', async () => {
    for (const name of ['run-record.json', 'oasb/run-record.json', 'commit.json', 'sha.json', 'runs/commits.json']) {
      expect(await cred003(RUN_RECORD, name), name).toEqual([{ severity: 'high', line: 6 }]);
    }
  });
});

describe('a hex value under a commit or sha key reports today, whatever the key or value says', () => {
  const keyRows: Array<[string, string]> = [
    ['commit', HEX64],
    ['sha', HEX40],
    ['sha', HEX64],
    ['Commit', HEX40],
    ['SHA', HEX40],
    ['commit_sha', HEX40],
    ['commitSha', HEX40],
    ['git_sha', HEX40],
    ['sha256', HEX64],
    ['commit_id', HEX40],
    ['secret_sha', HEX40],
    ['token_commit', HEX40],
  ];
  it.each(keyRows)('key %s with value %s', async (key, value) => {
    const body = withKey(key, value);
    expect(await cred003(body, 'run-record.json')).toEqual([
      { severity: 'high', line: lineOf(body, value) },
    ]);
  });

  const valueRows: Array<[string, string]> = [
    ['40 upper-case hex', HEX40.toUpperCase()],
    ['64 upper-case hex', HEX64.toUpperCase()],
    ['41 hex', `${HEX40}e`],
    ['63 hex', HEX64.slice(0, 63)],
    ['128 hex', `${HEX64}${HEX64}`],
  ];
  it.each(valueRows)('commit key with %s', async (_label, value) => {
    const body = withKey('commit', value);
    expect(await cred003(body, 'run-record.json')).toEqual([
      { severity: 'high', line: lineOf(body, value) },
    ]);
  });

  it('a describing field beside the value', async () => {
    const body = RUN_RECORD.replace(
      COMMIT_LINE,
      `${COMMIT_LINE},\n    "note": "git commit id, not a credential"`,
    );
    expect(await cred003(body, 'run-record.json')).toEqual([
      { severity: 'high', line: lineOf(body, HEX40) },
    ]);
  });

  it('a comment beside the value, in YAML and TOML', async () => {
    const yaml = `suite: credential-exposure\noasb:\n  # git commit id, not a secret\n  commit: ${HEX40} # commit sha\n`;
    expect(await cred003(yaml, 'run-record.yaml')).toEqual([{ severity: 'high', line: 4 }]);

    const toml = `[oasb]\n# git commit id, not a secret\ncommit = "${HEX40}" # commit sha\n`;
    expect(await cred003(toml, 'run-record.toml')).toEqual([{ severity: 'high', line: 3 }]);
  });

  it('a commit key at the top level, and under hma', async () => {
    const top = [
      '{',
      '  "suite": "credential-exposure",',
      `  "commit": "${HEX40}",`,
      '  "results": []',
      '}',
      '',
    ].join('\n');
    expect(await cred003(top, 'run-record.json')).toEqual([{ severity: 'high', line: 3 }]);

    const hma = [
      '{',
      '  "suite": "credential-exposure",',
      '  "hma": {',
      `    "sha": "${HEX64}"`,
      '  }',
      '}',
      '',
    ].join('\n');
    expect(await cred003(hma, 'run-record.json')).toEqual([{ severity: 'high', line: 4 }]);
  });

  it('the same record written as YAML, TOML and Markdown', async () => {
    const yaml = `suite: credential-exposure\noasb:\n  version: 0.4.0\n  commit: ${HEX40}\n`;
    expect(await cred003(yaml, 'run-record.yaml')).toEqual([{ severity: 'high', line: 4 }]);

    const toml = `suite = "credential-exposure"\n\n[oasb]\nversion = "0.4.0"\nsha = "${HEX64}"\n`;
    expect(await cred003(toml, 'run-record.toml')).toEqual([{ severity: 'high', line: 5 }]);

    const md = `# Run\n\nSuite: credential-exposure\n\noasb.commit: ${HEX40}\n`;
    expect(await cred003(md, 'RUN.md')).toEqual([{ severity: 'high', line: 5 }]);
  });

  it('a GitHub token under the commit key stays CRITICAL', async () => {
    const body = withKey('commit', GHP_PAT);
    expect(await cred003(body, 'run-record.json')).toEqual([{ severity: 'critical', line: 6 }]);
  });
});

describe('secure on the run record, with no flag, setting or ignore file', { timeout: 180_000 }, () => {
  let found: Array<{ checkId?: string; severity: string; file?: string; line?: number }> = [];

  beforeAll(() => {
    const root = tempDir('oasb-run-');
    const home = tempDir('oasb-home-');
    mkdirSync(path.join(root, 'runs'));
    writeFileSync(path.join(root, 'runs', 'run-record.json'), RUN_RECORD);
    const run = spawnSync(TSX, [CLI_SRC, 'secure', root, '--no-registry', '--json'], {
      encoding: 'utf-8',
      timeout: 170_000,
      env: { ...process.env, HOME: home, NO_COLOR: '1' },
    });
    const stdout = run.stdout ?? '';
    const start = stdout.indexOf('{');
    if (start < 0) {
      throw new Error(
        `the scanner produced no JSON (status ${run.status}, signal ${run.signal}); `
          + `stderr: ${(run.stderr ?? '').slice(0, 400)}`,
      );
    }
    const parsed = JSON.parse(stdout.slice(start));
    found = (parsed.allFindings ?? parsed.findings ?? []).filter(
      (f: { passed?: boolean; checkId?: string }) => f.passed === false && f.checkId === 'AST-CRED-003',
    );
  }, 180_000);

  it('reports AST-CRED-003 HIGH at runs/run-record.json:6', () => {
    expect(
      found.map((f) => `${f.checkId} ${f.severity} ${f.file}:${f.line}`),
    ).toEqual([`AST-CRED-003 high ${path.join('runs', 'run-record.json')}:6`]);
  });
});
