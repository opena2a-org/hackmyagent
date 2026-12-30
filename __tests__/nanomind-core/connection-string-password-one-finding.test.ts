// #538. One password in a connection-string URL is one finding.
//
// Two checks read such a URL: SEM-CRED-001 ("Password embedded in URL"), in
// the files of the static walk, and the AST-CRED-003 finding for a
// connection-string password, in every artifact the analyzers reach. Where
// both report the URL of one file and line, the scan lists that URL once: the
// SEM-CRED-001 finding, at the higher of the two severities. Where SEM-CRED-001
// does not report the line, the AST-CRED-003 finding is listed as its own.
//
// Each test runs the static scan and the analyzers over a real file, with no
// flag, setting or ignore file. The schemes are assembled at run time so this
// file carries no connection-string literal. Every password and key below is
// synthetic.

import { describe, it, expect } from 'vitest';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { mergeFindings, runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';
import type { SecurityFindingDraft } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';

const EVIDENCE = 'Connection string password: [REDACTED]';
const SEP = ':' + '//';
const HOST = 'db.prod.acme.io:5432/app';
const url = (scheme: string, userinfo: string, rest = HOST) => `${scheme}${SEP}${userinfo}@${rest}`;

const PASSWORD = 'Zq8vLm2Rt5Wx';
const OTHER_PASSWORD = 'Hn4cTy7Bd1Ks';
const NPM_TOKEN = 'npm' + '_' + ['Qw3rT7yU1o', 'P5aS9dF2gH', '6jK0lZ4xC8', 'vB3nM7'].join('');

const STATIC_ID = 'SEM-CRED-001';
const STATIC_NAME = 'Password embedded in URL';
const AST_ID = 'AST-CRED-003';

async function scan(files: Record<string, string>) {
  const dir = tempDir('hma-538-one-');
  for (const [file, content] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, file)), { recursive: true });
    writeFileSync(join(dir, file), content, 'utf-8');
  }
  const statics = await new HardeningScanner().scan({ targetDir: dir });
  const { mergedFindings } = await runNanoMindScan(dir, statics.findings, statics.projectType);
  return mergedFindings.filter(f => f.passed === false);
}
type Found = Awaited<ReturnType<typeof scan>>[number];

const isUrlFinding = (f: Found) =>
  (f.checkId === STATIC_ID && f.name === STATIC_NAME) ||
  (f.checkId === AST_ID && f.details?.evidence !== undefined && String(f.details.evidence).startsWith(EVIDENCE));
/** The findings that report a URL password, as `file:line check severity`, sorted. */
const urlFindings = (findings: Found[]) =>
  findings
    .filter(isUrlFinding)
    .map(f => `${f.file}:${f.line} ${f.checkId} ${f.severity}`)
    .sort();
/** Every failed credential finding of one file and line. */
const credentialFindingsAt = (findings: Found[], file: string, line: number) =>
  findings
    .filter(f => f.file === file && f.line === line && /^(?:AST-CRED|SEM-CRED)-/.test(f.checkId))
    .map(f => `${f.checkId} ${f.severity}`)
    .sort();

describe('#538: one URL password is listed once', () => {
  it('a .env holding one URL password: one failed credential finding for that line, critical', async () => {
    const findings = await scan({ '.env': `APP_NAME=billing\nDATABASE_URL=${url('postgres', `svc:${PASSWORD}`)}\n` });
    expect(credentialFindingsAt(findings, '.env', 2)).toEqual([`${STATIC_ID} critical`]);
    expect(urlFindings(findings)).toEqual([`.env:2 ${STATIC_ID} critical`]);
    expect(JSON.stringify(findings)).not.toContain(PASSWORD);
  }, 120_000);

  for (const [file, content, line] of [
    ['config.json', `{\n  "db": "${url('mongodb', `svc:${PASSWORD}`)}"\n}\n`, 2],
    ['config.yaml', `database:\n  url: ${url('mysql', `svc:${PASSWORD}`)}\n`, 2],
    ['.claude/settings.json', `{\n  "env": {"DATABASE_URL": "${url('postgres', `svc:${PASSWORD}`)}"}\n}\n`, 2],
    ['CLAUDE.md', `# Notes\n\nConnect with ${url('postgres', `svc:${PASSWORD}`)}\n`, 3],
    ['mcp.json', `{\n  "mcpServers": {\n    "pg": {\n      "command": "npx",\n      "env": {"DATABASE_URL": "${url('postgres', `svc:${PASSWORD}`)}"}\n    }\n  }\n}\n`, 5],
  ] as const) {
    it(`${file}, a file of the static walk: the URL is listed once, critical`, async () => {
      const findings = await scan({ [file]: content });
      expect(urlFindings(findings)).toEqual([`${file}:${line} ${STATIC_ID} critical`]);
      expect(JSON.stringify(findings)).not.toContain(PASSWORD);
    }, 120_000);
  }

  it('two URLs on two lines are two findings', async () => {
    const findings = await scan({
      '.env': `DATABASE_URL=${url('postgres', `svc:${PASSWORD}`)}\nREPLICA_URL=${url('mysql', `svc:${OTHER_PASSWORD}`)}\n`,
    });
    expect(urlFindings(findings)).toEqual([`.env:1 ${STATIC_ID} critical`, `.env:2 ${STATIC_ID} critical`]);
    expect(JSON.stringify(findings)).not.toContain(PASSWORD);
    expect(JSON.stringify(findings)).not.toContain(OTHER_PASSWORD);
  }, 120_000);

  it('a secret of another kind on the same line as the URL is still its own finding', async () => {
    const findings = await scan({
      '.env': `APP_NAME=billing\nDATABASE_URL=${url('postgres', `svc:${PASSWORD}`)} NPM_TOKEN=${NPM_TOKEN}\n`,
    });
    const onLine = findings.filter(f => f.file === '.env' && f.line === 2);
    expect(urlFindings(findings)).toEqual([`.env:2 ${STATIC_ID} critical`]);
    const others = onLine.filter(f => f.checkId === AST_ID && !isUrlFinding(f));
    expect(others.map(f => f.severity)).toEqual(['high']);
    expect(JSON.stringify(findings)).not.toContain(PASSWORD);
    expect(JSON.stringify(findings)).not.toContain(NPM_TOKEN);
  }, 120_000);

  describe('where no static check reports the line, the AST-CRED-003 finding is listed as its own', () => {
    for (const [file, content, line] of [
      ['app.py', `X = 1\nDB = "${url('postgres', `svc:${PASSWORD}`)}"\n`, 2],
      ['app.ts', `const a = 1;\nexport const db = "${url('postgres', `svc:${PASSWORD}`)}";\n`, 2],
      ['docker-compose.yml', `services:\n  app:\n    environment:\n      - DATABASE_URL=${url('postgres', `svc:${PASSWORD}`)}\n`, 4],
      ['notes.md', `# Setup\n\nConnect with ${url('postgres', `svc:${PASSWORD}`)}\n`, 3],
      // A Redis URL with a password and no user name, which SEM-CRED-001 does not read.
      ['.env', `APP_NAME=billing\nREDIS_URL=${url('redis', `:${PASSWORD}`, 'cache.prod.acme.io:6379/0')}\n`, 2],
    ] as const) {
      it(file, async () => {
        const findings = await scan({ [file]: content });
        expect(urlFindings(findings)).toEqual([`${file}:${line} ${AST_ID} critical`]);
        expect(JSON.stringify(findings)).not.toContain(PASSWORD);
      }, 120_000);
    }
  });

  it('two URLs on one line: the static finding and the AST-CRED-003 finding are both listed', async () => {
    // SEM-CRED-001 reads the line as one URL and gives one finding. The second
    // password has no finding of its own there, so the AST-CRED-003 finding of
    // the line is kept beside it.
    const findings = await scan({
      '.env': `DATABASE_URL=${url('postgres', `svc:${PASSWORD}`)} CACHE_URL=${url('redis', `:${OTHER_PASSWORD}`, 'cache.prod.acme.io:6379/0')}\n`,
    });
    expect(urlFindings(findings)).toEqual([`.env:1 ${AST_ID} critical`, `.env:1 ${STATIC_ID} high`]);
    expect(JSON.stringify(findings)).not.toContain(PASSWORD);
    expect(JSON.stringify(findings)).not.toContain(OTHER_PASSWORD);
  }, 120_000);
});

describe('#538: which static finding a connection-string finding joins', () => {
  // The AST-CRED-003 finding of a real scan of a .env, taken before the merge,
  // then merged with static findings written here.
  async function connectionStringFinding() {
    const dir = tempDir('hma-538-merge-');
    writeFileSync(join(dir, '.env'), `APP_NAME=billing\nDATABASE_URL=${url('postgres', `svc:${PASSWORD}`)}\n`, 'utf-8');
    const { astFindings } = await runNanoMindScan(dir, []);
    const hits = astFindings.filter(f => !f.passed && f.checkId === AST_ID && f.evidence === EVIDENCE);
    expect(hits).toHaveLength(1);
    expect(hits[0]).toMatchObject({ file: '.env', line: 2, severity: 'critical' });
    return hits;
  }
  const staticFinding = (over: Partial<SecurityFindingDraft>): SecurityFindingDraft => ({
    checkId: STATIC_ID,
    name: STATIC_NAME,
    description: 'd',
    category: 'Credential Protection',
    severity: 'high',
    passed: false,
    message: 'm',
    fixable: false,
    file: '.env',
    line: 2,
    ...over,
  });
  const listed = (merged: SecurityFindingDraft[]) => merged.map(f => `${f.checkId} ${f.file}:${f.line} ${f.severity}`);

  it('the static URL finding of the same file and line: joined, and raised to critical', async () => {
    const merged = mergeFindings([staticFinding({})], await connectionStringFinding());
    expect(listed(merged)).toEqual([`${STATIC_ID} .env:2 critical`]);
  }, 120_000);

  it('the static finding that stays names the other check: its id and the count 1, and nothing else', async () => {
    const merged = mergeFindings([staticFinding({})], await connectionStringFinding());
    expect(merged).toHaveLength(1);
    expect(merged[0].alsoReportedBy).toEqual([{ checkId: AST_ID, count: 1 }]);
    expect(JSON.stringify(merged)).not.toContain(PASSWORD);
  }, 120_000);

  it('a static URL finding already critical stays critical', async () => {
    const merged = mergeFindings([staticFinding({ severity: 'critical' })], await connectionStringFinding());
    expect(listed(merged)).toEqual([`${STATIC_ID} .env:2 critical`]);
  }, 120_000);

  for (const [name, over] of [
    ['on another line', { line: 3 }],
    ['in another file', { file: 'prod.env' }],
    ['with no line', { line: undefined }],
    ['of another check', { checkId: 'SEM-CRED-002', name: 'Hardcoded secret in config' }],
    ['for a placeholder or default password', { name: 'Placeholder or default password in URL', severity: 'low' }],
    ['that passed', { passed: true }],
    ['that the person set aside', { suppressed: true, suppressedBy: 'ignore-flag' }],
  ] as Array<[string, Partial<SecurityFindingDraft>]>) {
    it(`a static finding ${name}: unchanged, and the AST-CRED-003 finding is listed beside it`, async () => {
      const before = staticFinding(over);
      const merged = mergeFindings([before], await connectionStringFinding());
      expect(merged).toHaveLength(2);
      expect(merged[0]).toEqual(before);
      expect(merged[1]).toMatchObject({ checkId: AST_ID, file: '.env', line: 2, severity: 'critical' });
    }, 120_000);
  }
});
