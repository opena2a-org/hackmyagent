/**
 * The user's own verdict on a finding is one row in a local file,
 * ~/.opena2a/hma-finding-verdicts.jsonl (src/telemetry/finding-verdicts.ts).
 *
 * A row holds the check id, the severity, a SHA-256 of the file the finding
 * names, the classifier's class and confidence when the report carries them,
 * the verdict, the tool version and the time, and nothing else: no content of
 * the file and no path. The file is readable and writable by its owner only.
 * The module that writes it imports nothing that can open a connection.
 *
 * The cells that read a mode set the umask to 022, under which a file created
 * with no mode is 0644, so the result does not depend on the umask of the
 * shell that runs the suite.
 */
import { describe, it, expect, afterEach } from 'vitest';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import ts from 'typescript';
import { tempDir } from '../helpers/temp-dir';
import {
  appendFindingVerdict,
  buildFindingVerdictRow,
  getFindingVerdictsPath,
  hashFindingFile,
  isFindingVerdict,
  reportFindings,
  selectFinding,
  type FindingVerdictRow,
} from '../../src/telemetry/finding-verdicts';

const MODULE = path.resolve(__dirname, '..', '..', 'src', 'telemetry', 'finding-verdicts.ts');
const FILE_NAME = 'hma-finding-verdicts.jsonl';
const WHEN = new Date('2026-03-04T05:06:07.000Z');

// Strings that stand only in the fixture's path, message and file content. A
// row that holds any of them holds a path or content.
const PATH_CANARY = 'canary-dir-7f3a';
const CONTENT_CANARY = 'canary-content-91bc';

const classified = {
  checkId: 'CRED-001',
  name: 'Exposed Credential',
  description: `key found in ${CONTENT_CANARY}`,
  category: 'credentials',
  severity: 'critical',
  passed: false,
  message: `key ${CONTENT_CANARY}`,
  file: `${PATH_CANARY}/mcp.json`,
  line: 15,
  fixable: true,
  nanomindIntent: { classification: 'malicious', confidence: 0.97, modelVersion: 'fixture-model-v1' },
  redactionStatus: 'clean',
  redactedShapes: [],
};
const unclassified = {
  checkId: 'MCP-002',
  name: 'Fixture finding with no class',
  severity: 'high',
  passed: false,
  message: 'no class on this one',
  file: 'server.json',
  line: 3,
};
const report = (findings: unknown[]): string => JSON.stringify({ hackmyagentVersion: '0.0.0-fixture', findings });

const savedOpena2aHome = process.env.OPENA2A_HOME;
let savedUmask: number | undefined;
afterEach(() => {
  if (savedOpena2aHome === undefined) delete process.env.OPENA2A_HOME;
  else process.env.OPENA2A_HOME = savedOpena2aHome;
  if (savedUmask !== undefined) process.umask(savedUmask);
  savedUmask = undefined;
});
function umask022(): void {
  savedUmask = process.umask(0o022);
}
const modeOf = (p: string): string => (fs.statSync(p).mode & 0o777).toString(8);
const rowsOf = (p: string): unknown[] =>
  fs.readFileSync(p, 'utf-8').split('\n').filter((l) => l.length > 0).map((l) => JSON.parse(l));

describe('a row of the verdict file', () => {
  it('holds exactly the check id, severity, content hash, class, confidence, verdict, tool version and time', () => {
    const [finding] = reportFindings(report([classified]))!;
    const row = buildFindingVerdictRow(finding, 'noise', 'ab'.repeat(32), '9.9.9-fixture', WHEN);
    expect(row).toStrictEqual({
      checkId: 'CRED-001',
      severity: 'critical',
      contentHash: 'ab'.repeat(32),
      modelClass: 'malicious',
      modelConfidence: 0.97,
      verdict: 'noise',
      toolVersion: '9.9.9-fixture',
      time: '2026-03-04T05:06:07.000Z',
    });
    expect(Object.keys(row)).toEqual([
      'checkId', 'severity', 'contentHash', 'modelClass', 'modelConfidence', 'verdict', 'toolVersion', 'time',
    ]);
  });

  it('leaves out the class and the confidence when the finding carries none', () => {
    const [finding] = reportFindings(report([unclassified]))!;
    const row = buildFindingVerdictRow(finding, 'real', 'cd'.repeat(32), '9.9.9-fixture', WHEN);
    expect(Object.keys(row)).toEqual(['checkId', 'severity', 'contentHash', 'verdict', 'toolVersion', 'time']);
    expect(row.verdict).toBe('real');
  });

  it.each([
    ['a class the classifier does not give', { classification: 'harmless', confidence: 0.5 }],
    ['a confidence that is not a number', { classification: 'benign', confidence: '0.5' }],
    ['a confidence above 1', { classification: 'benign', confidence: 1.5 }],
    ['a class with no confidence', { classification: 'benign' }],
  ])('takes the class and the confidence together or not at all: %s', (_what, nanomindIntent) => {
    const [finding] = reportFindings(report([{ ...unclassified, nanomindIntent }]))!;
    const row = buildFindingVerdictRow(finding, 'real', null, '9.9.9-fixture', WHEN);
    expect(Object.keys(row)).toEqual(['checkId', 'severity', 'contentHash', 'verdict', 'toolVersion', 'time']);
  });

  it('holds no path and no content of the finding', () => {
    const [finding] = reportFindings(report([classified]))!;
    const text = JSON.stringify(buildFindingVerdictRow(finding, 'real', 'ef'.repeat(32), '9.9.9-fixture', WHEN));
    expect(text).not.toContain(PATH_CANARY);
    expect(text).not.toContain(CONTENT_CANARY);
    expect(text).not.toContain('mcp.json');
  });

  it('knows two verdicts, real and noise', () => {
    expect(isFindingVerdict('real')).toBe(true);
    expect(isFindingVerdict('noise')).toBe(true);
    for (const other of ['', 'Real', 'false-positive', 'benign', undefined, 1]) {
      expect(isFindingVerdict(other), String(other)).toBe(false);
    }
  });
});

describe('the findings of a report', () => {
  it('are read from the findings list of the JSON document', () => {
    expect(reportFindings(report([classified, unclassified]))).toEqual([
      {
        checkId: 'CRED-001', severity: 'critical', file: `${PATH_CANARY}/mcp.json`, line: 15,
        modelClass: 'malicious', modelConfidence: 0.97,
      },
      { checkId: 'MCP-002', severity: 'high', file: 'server.json', line: 3 },
    ]);
  });

  it.each([
    ['text that is not JSON', 'not json {'],
    ['a JSON array', '[]'],
    ['a document with no findings list', '{"score": 10}'],
    ['a findings entry that is not a list', '{"findings": "none"}'],
  ])('%s is not a report', (_what, text) => {
    expect(reportFindings(text)).toBeNull();
  });

  it('an entry with no check id or no severity is not a finding to record a verdict on', () => {
    const entries = [
      null,
      'CRED-001',
      { severity: 'high' },
      { checkId: 'CRED-001' },
      { checkId: 'CRED-001', severity: 'urgent' },
      { checkId: 'cred 001\n', severity: 'high' },
    ];
    expect(reportFindings(report(entries))).toEqual([]);
  });

  it('one finding is picked by check id, and by file and line where the id is on several', () => {
    const second = { ...classified, file: 'other.json', line: 2, severity: 'high' };
    const findings = reportFindings(report([classified, second, unclassified]))!;
    expect(selectFinding(findings, { checkId: 'MCP-002' })).toMatchObject({ kind: 'one', finding: { checkId: 'MCP-002' } });
    expect(selectFinding(findings, { checkId: 'NOPE-001' })).toEqual({ kind: 'none' });
    expect(selectFinding(findings, { checkId: 'CRED-001' })).toEqual({ kind: 'several', count: 2 });
    expect(selectFinding(findings, { checkId: 'CRED-001', file: 'other.json' }))
      .toMatchObject({ kind: 'one', finding: { severity: 'high', line: 2 } });
    expect(selectFinding(findings, { checkId: 'CRED-001', line: 15 }))
      .toMatchObject({ kind: 'one', finding: { severity: 'critical' } });
    expect(selectFinding(findings, { checkId: 'CRED-001', file: 'other.json', line: 15 })).toEqual({ kind: 'none' });
  });

  it('findings that give the same row count as one', () => {
    const again = { ...classified, line: 40 };
    const findings = reportFindings(report([classified, again]))!;
    expect(selectFinding(findings, { checkId: 'CRED-001' })).toMatchObject({ kind: 'one', finding: { line: 15 } });
  });
});

describe('the content hash', () => {
  it('is the SHA-256 of the file the finding names, read under the directory the report was made from', () => {
    const dir = tempDir('hma-verdict-target-');
    fs.mkdirSync(path.join(dir, PATH_CANARY));
    const bytes = Buffer.from(`{"key": "${CONTENT_CANARY}"}\n\u00e9\n`, 'utf-8');
    fs.writeFileSync(path.join(dir, PATH_CANARY, 'mcp.json'), bytes);
    expect(hashFindingFile(dir, `${PATH_CANARY}/mcp.json`)).toBe(createHash('sha256').update(bytes).digest('hex'));
  });

  it('is null where there is no regular file to read', () => {
    const dir = tempDir('hma-verdict-target-');
    fs.mkdirSync(path.join(dir, 'a-directory'));
    expect(hashFindingFile(dir, 'missing.json')).toBeNull();
    expect(hashFindingFile(dir, 'a-directory')).toBeNull();
  });
});

describe('the verdict file', () => {
  const row = (verdict: 'real' | 'noise'): FindingVerdictRow => ({
    checkId: 'CRED-001',
    severity: 'critical',
    contentHash: 'ab'.repeat(32),
    verdict,
    toolVersion: '9.9.9-fixture',
    time: WHEN.toISOString(),
  });

  it('is in the folder that holds the config file', () => {
    const home = tempDir('hma-verdict-home-');
    process.env.OPENA2A_HOME = home;
    expect(getFindingVerdictsPath()).toBe(path.join(home, FILE_NAME));
  });

  it('gets one line per verdict, appended after the lines it has', () => {
    const p = path.join(tempDir('hma-verdict-home-'), FILE_NAME);
    appendFindingVerdict(p, row('real'));
    appendFindingVerdict(p, row('noise'));
    expect(rowsOf(p)).toEqual([row('real'), row('noise')]);
    expect(fs.readFileSync(p, 'utf-8').endsWith('\n')).toBe(true);
  });

  it('is created 0600, in a directory created 0700', () => {
    umask022();
    const dir = path.join(tempDir('hma-verdict-home-'), '.opena2a');
    const p = path.join(dir, FILE_NAME);
    appendFindingVerdict(p, row('real'));
    expect(modeOf(p)).toBe('600');
    expect(modeOf(dir)).toBe('700');
  });

  it('left at 0644 is narrowed to 0600 by the next row, and keeps its rows', () => {
    umask022();
    const p = path.join(tempDir('hma-verdict-home-'), FILE_NAME);
    fs.writeFileSync(p, JSON.stringify(row('real')) + '\n');
    fs.chmodSync(p, 0o644);
    expect(modeOf(p)).toBe('644');

    appendFindingVerdict(p, row('noise'));

    expect(modeOf(p)).toBe('600');
    expect(rowsOf(p)).toEqual([row('real'), row('noise')]);
  });
});

describe('the module that keeps the verdict file sends nothing', () => {
  const source = ts.createSourceFile(MODULE, fs.readFileSync(MODULE, 'utf-8'), ts.ScriptTarget.Latest, true);

  it('imports only fs, crypto, os and path', () => {
    const imported: string[] = [];
    const visit = (n: ts.Node): void => {
      if (ts.isImportDeclaration(n) && ts.isStringLiteral(n.moduleSpecifier)) imported.push(n.moduleSpecifier.text);
      if (ts.isCallExpression(n) && n.arguments.length === 1 && ts.isStringLiteral(n.arguments[0])
        && (n.expression.kind === ts.SyntaxKind.ImportKeyword
          || (ts.isIdentifier(n.expression) && n.expression.text === 'require'))) {
        imported.push(n.arguments[0].text);
      }
      ts.forEachChild(n, visit);
    };
    visit(source);
    expect(imported.sort()).toEqual(['crypto', 'fs', 'os', 'path']);
  });

  it('calls nothing named fetch or request', () => {
    const calls: string[] = [];
    const visit = (n: ts.Node): void => {
      if (ts.isIdentifier(n) && /^(fetch|request|XMLHttpRequest|WebSocket)$/.test(n.text)) calls.push(n.text);
      ts.forEachChild(n, visit);
    };
    visit(source);
    expect(calls).toEqual([]);
  });
});
