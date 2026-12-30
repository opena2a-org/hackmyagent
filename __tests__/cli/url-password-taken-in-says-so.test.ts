/**
 * #538. A URL password that two checks report is listed once, and the result
 * says so in the form every other joined finding uses.
 *
 * Run on the build, with no flag, setting or ignore file beyond the ones that
 * keep the run to the tree:
 *
 *  - a .env with one URL password gives one finding, SEM-CRED-001, whose
 *    `alsoReportedBy` names AST-CRED-003 with the count 1, and the text report
 *    shows the "also reported by" words once, on that finding's `Check:` line;
 *  - the line that says how many semantic findings were added counts the
 *    findings that stand in the result as entries of their own: none for that
 *    .env, two for two URLs on two lines that no static check reports.
 *
 * The schemes are assembled at run time so this file carries no
 * connection-string literal. Every password below is synthetic.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import path from 'node:path';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const SEP = ':' + '//';
const PASSWORD = 'Zq8vLm2Rt5Wx';
const OTHER_PASSWORD = 'Hn4cTy7Bd1Ks';
const url = (scheme: string, password: string, rest: string) => `${scheme}${SEP}svc:${password}@${rest}`;

const STATIC_ID = 'SEM-CRED-001';
const STATIC_NAME = 'Password embedded in URL';
const AST_ID = 'AST-CRED-003';
const ALSO = `also reported by ${AST_ID} (1 finding)`;
const COUNT_LINE = /^NanoMind: (\d+) artifact\(s\) compiled, (\d+) semantic finding\(s\) added$/m;

interface JsonFinding {
  checkId: string;
  name?: string;
  file?: string;
  line?: number;
  severity?: string;
  passed?: boolean;
  alsoReportedBy?: Array<{ checkId: string; count: number }>;
}

let home: string;

/** One run of `secure` on `tree`; one HOME for every run. */
function secure(tree: string, ...args: string[]): { stdout: string; stderr: string } {
  const run = spawnSync(process.execPath, [CLI, 'secure', tree, '--no-machine-posture', ...args], {
    encoding: 'utf8',
    timeout: 240_000,
    maxBuffer: 64 * 1024 * 1024,
    env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: home },
  });
  // Each tree holds a critical finding: the scan ends with exit code 1.
  expect(run.status, run.stderr).toBe(1);
  return { stdout: run.stdout ?? '', stderr: run.stderr ?? '' };
}

function tree(prefix: string, file: string, content: string): string {
  const dir = tempDir(prefix);
  writeFileSync(path.join(dir, file), content, 'utf-8');
  return dir;
}

/** The count the "semantic finding(s) added" line of a text run gives. */
function countAdded(stderr: string): number {
  const line = COUNT_LINE.exec(stderr);
  expect(line, stderr).not.toBeNull();
  return Number(line![2]);
}

const failedAt = (findings: JsonFinding[], file: string) =>
  findings.filter((f) => f.passed === false && f.file === file);

describe('#538: a URL password two checks report is one finding that names the other check', { timeout: 600_000 }, () => {
  let dotenv: string;
  let json: JsonFinding[];
  let text: { stdout: string; stderr: string };

  beforeAll(() => {
    assertDistFresh();
    home = tempDir('hma-538-says-so-home-');
    dotenv = tree(
      'hma-538-says-so-',
      '.env',
      `APP_NAME=billing\nDATABASE_URL=${url('postgres', PASSWORD, 'db.prod.acme.io:5432/app')}\n`,
    );
    const jsonRun = secure(dotenv, '--json');
    expect(jsonRun.stdout).not.toContain(PASSWORD);
    json = (JSON.parse(jsonRun.stdout) as { findings: JsonFinding[] }).findings;
    text = secure(dotenv);
  });

  it('--json: one finding for the URL, critical, whose alsoReportedBy names AST-CRED-003 with the count 1', () => {
    const urlFindings = failedAt(json, '.env').filter(
      (f) => (f.checkId === STATIC_ID && f.name === STATIC_NAME) || f.checkId === AST_ID,
    );
    expect(urlFindings).toHaveLength(1);
    expect(urlFindings[0]).toMatchObject({ checkId: STATIC_ID, file: '.env', line: 2, severity: 'critical' });
    expect(urlFindings[0].alsoReportedBy).toEqual([{ checkId: AST_ID, count: 1 }]);
    // The record is the check id and the count: two keys, nothing of the value.
    expect(Object.keys(urlFindings[0].alsoReportedBy![0]).sort()).toEqual(['checkId', 'count']);
    // No other finding of the run took one in.
    expect(json.filter((f) => f.alsoReportedBy)).toHaveLength(1);
  });

  it('text: the "also reported by" words are shown once, on the Check: line of that finding', () => {
    expect(text.stdout).not.toContain(PASSWORD);
    const lines = text.stdout.split('\n').filter((l) => l.includes('also reported by'));
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain(`Check: ${STATIC_ID} · ${ALSO}`);
  });

  it('the count of semantic findings added does not include the finding that was joined', () => {
    // The semantic pass reported the URL, and the static finding took it in:
    // no semantic finding stands in the result as an entry of its own.
    expect(json.filter((f) => f.passed === false && f.checkId.startsWith('AST-'))).toEqual([]);
    expect(countAdded(text.stderr)).toBe(0);
  });

  it('two URLs on two lines that no static check reports: the count is two', () => {
    const dir = tree(
      'hma-538-says-so-two-',
      'app.py',
      [
        'X = 1',
        `DB = "${url('postgres', PASSWORD, 'db.prod.acme.io:5432/app')}"`,
        `RO = "${url('mysql', OTHER_PASSWORD, 'ro.prod.acme.io:3306/app')}"`,
        '',
      ].join('\n'),
    );
    const jsonRun = secure(dir, '--json');
    expect(jsonRun.stdout).not.toContain(PASSWORD);
    expect(jsonRun.stdout).not.toContain(OTHER_PASSWORD);
    const found = failedAt((JSON.parse(jsonRun.stdout) as { findings: JsonFinding[] }).findings, 'app.py')
      .filter((f) => f.checkId.startsWith('AST-'));
    expect(found.map((f) => `${f.checkId}:${f.line} ${f.severity}`).sort()).toEqual([
      `${AST_ID}:2 critical`,
      `${AST_ID}:3 critical`,
    ]);
    // Entries of their own took nothing in and name no other check.
    expect(found.filter((f) => f.alsoReportedBy)).toEqual([]);

    const run = secure(dir);
    expect(run.stdout).not.toContain('also reported by');
    expect(countAdded(run.stderr)).toBe(2);
  });
});
