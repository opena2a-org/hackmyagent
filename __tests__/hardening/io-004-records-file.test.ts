/**
 * IO-004 (path traversal) records what it matched: `file` is the first
 * matching file, relative to the scanned directory, `line` is the 1-based
 * line of the first `readFile` in that file, and `details.files` lists every
 * matching file with each one's line in `details.lines`.
 *
 * Before this the failing record carried no file, and a failed finding with
 * no file is left out of the report and the score.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { ScanOptions, ScanResult } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';

type Finding = NonNullable<ScanResult['allFindings']>[number];

const API_PACKAGE = JSON.stringify({ name: 'probe-api', version: '1.0.0', dependencies: { express: '4.19.2' } });

/** `req.params` reaches `readFile` on line 5; no path.normalize, no path.resolve. */
const FILES_JS = [
  "const fs = require('node:fs/promises');",
  '',
  'module.exports = (app) => {',
  "  app.get('/files/:name', async (req, res) => {",
  '    res.send(await fs.readFile(req.params.name));',
  '  });',
  '};',
  '',
].join('\n');

/** The same hazard with `readFile` on line 2. */
const EXPORT_JS = [
  "module.exports = (app) => app.get('/export/:name', async (req, res) => {",
  "  res.send(await require('node:fs/promises').readFile(req.params.name));",
  '});',
  '',
].join('\n');

const FILES = path.join('src', 'files.js');
const EXPORT = path.join('src', 'zz-export.js');

function project(files: Record<string, string>): string {
  const dir = tempDir('hma-io-004-file-');
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}

function scan(targetDir: string, options: Partial<ScanOptions> = {}): Promise<ScanResult> {
  return new HardeningScanner().scan({ targetDir, autoFix: false, ...options });
}

function io004(findings: Finding[] | undefined): Finding[] {
  return (findings ?? []).filter((f) => f.checkId === 'IO-004');
}

describe('IO-004 records the file and line of the path traversal it reports', () => {
  it('IO-004 names the file and line that pass req.params to readFile', async () => {
    const targetDir = project({ [FILES]: FILES_JS });
    const result = await scan(targetDir);
    const findings = (result.allFindings || result.findings || []) as Finding[];
    const failed = findings.filter((f) => !f.passed && f.checkId === 'IO-004');

    expect(failed).toHaveLength(1);
    expect(failed[0].file).toBe(FILES);
    expect(failed[0].line).toBe(5);
    expect(failed[0].severity).toBe('high');
    expect(failed[0].details).toEqual({ files: [FILES], lines: { [FILES]: 5 } });
  });

  it('on an API project the finding is in the reported list, with its file and line', async () => {
    const result = await scan(project({ 'package.json': API_PACKAGE, [FILES]: FILES_JS }));
    expect(io004(result.findings)).toHaveLength(1);
    expect(io004(result.findings)[0]).toMatchObject({ passed: false, severity: 'high', file: FILES, line: 5 });
  });

  it('two matching files: file and line are the first, details lists both', async () => {
    const result = await scan(project({ 'package.json': API_PACKAGE, [FILES]: FILES_JS, [EXPORT]: EXPORT_JS }));
    const [finding, ...rest] = io004(result.allFindings);
    expect(rest).toEqual([]);
    expect(finding).toMatchObject({ passed: false, severity: 'high', file: FILES, line: 5 });
    expect(finding.details).toEqual({ files: [FILES, EXPORT], lines: { [FILES]: 5, [EXPORT]: 2 } });
  });

  it.each([
    ['.hmaignore', (dir: string): Partial<ScanOptions> => {
      fs.writeFileSync(path.join(dir, '.hmaignore'), 'src/files.js\n');
      return {};
    }],
    ['ignorePaths', (): Partial<ScanOptions> => ({ ignorePaths: ['src/files.js'] })],
  ])('two matching files, %s names the first: the finding stands on the second, with that file\'s line', async (_how, setAside) => {
    const dir = project({ 'package.json': API_PACKAGE, [FILES]: FILES_JS, [EXPORT]: EXPORT_JS });
    const result = await scan(dir, setAside(dir));

    for (const list of [result.findings, result.allFindings]) {
      const [finding, ...rest] = io004(list);
      expect(rest).toEqual([]);
      expect(finding).toMatchObject({ passed: false, severity: 'high', file: EXPORT, line: 2 });
      expect(finding.details).toEqual({ files: [EXPORT], lines: { [EXPORT]: 2 } });
    }
    // Nothing of IO-004 was set aside, so the result names no IO-004 row.
    const rows = [...(result.suppressed ?? []), ...(result.outOfScope ?? [])];
    expect(rows.filter((r) => r.checkId === 'IO-004')).toEqual([]);
  });

  it('two matching files, .hmaignore names both: the result says IO-004 was put out of scope and by what', async () => {
    const dir = project({
      'package.json': API_PACKAGE,
      [FILES]: FILES_JS,
      [EXPORT]: EXPORT_JS,
      '.hmaignore': 'src/files.js\nsrc/zz-export.js\n',
    });
    const result = await scan(dir);

    expect(io004(result.findings)).toEqual([]);
    expect((result.outOfScope ?? []).filter((r) => r.checkId === 'IO-004')).toEqual([
      { checkId: 'IO-004', name: 'Path Traversal Protection', category: 'io', severity: 'high', count: 1, suppressedBy: 'hmaignore-path' },
    ]);
  });

  it.each([
    ['path.resolve', "const path = require('node:path');\nconst safe = (name) => path.resolve('/srv/files', name);\n"],
    ['path.normalize', "const path = require('node:path');\nconst safe = (name) => path.normalize(name);\n"],
  ])('a file that also holds %s passes as before, with no file, line or details', async (_marker, extra) => {
    const result = await scan(project({ 'package.json': API_PACKAGE, [FILES]: extra + FILES_JS }));
    const [finding, ...rest] = io004(result.allFindings);
    expect(rest).toEqual([]);
    expect(finding.passed).toBe(true);
    expect(finding.file).toBeUndefined();
    expect(finding.line).toBeUndefined();
    expect(finding.details).toBeUndefined();
    expect(io004(result.findings).filter((f) => !f.passed)).toEqual([]);
  });
});
