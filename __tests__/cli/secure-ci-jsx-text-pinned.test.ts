/**
 * `secure --ci` on a page whose JSX text reads `eval() and new Function()`,
 * as it reports the page today.
 *
 * The report behind this file ran `secure --ci` on a Next.js site and got two
 * critical "Unsafe deserialization" findings on the line of a blog page that
 * holds `<span>eval() and new Function()</span>`. The page here has that line
 * as its line 4 and is scanned with a new HOME, no setting and no ignore
 * file:
 *
 *   - as JSON: NEMO-009 "eval()" and "new Function()" at CRITICAL on the
 *     page's line, a failing verdict and exit code 1;
 *   - as the printed report: CRITICAL, each name, then the file and line;
 *   - with an `onClick` that calls eval( two lines below the text: the two
 *     findings of the text and one more at the line of the call.
 *
 * __tests__/hardening/nemo-009-jsx-text-findings.test.ts holds the same rule
 * in process, one shape of text, file and call at a time. Directories come
 * from `tempDir()`.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { createSpawnBudget } from '../helpers/spawn-budget';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFresh);

const budget = createSpawnBudget();

interface Finding {
  checkId: string;
  name: string;
  severity: string;
  passed: boolean;
  file?: string;
  line?: number;
}

interface Report {
  findings: Finding[];
  verdict: string;
  counts: { critical: number; high: number };
}

type Files = Readonly<Record<string, string>>;

function write(files: Files): string {
  const dir = tempDir('hma-jsx-text-');
  for (const [name, body] of Object.entries(files)) {
    const file = path.join(dir, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, body);
  }
  return dir;
}

function run(dir: string, flags: string[]): { code: number | null; stdout: string } {
  const res = budget.run(process.execPath, [BUILT_CLI, 'secure', dir, ...flags], {
    env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: tempDir('hma-home-') },
  });
  return { code: res.status, stdout: String(res.stdout ?? '') };
}

/** `checkId severity file:line name` of every failing high or critical finding, sorted. */
const highAndCritical = (report: Report): string[] =>
  report.findings
    .filter((f) => f.passed === false && (f.severity === 'high' || f.severity === 'critical'))
    .map((f) => `${f.checkId} ${f.severity} ${String(f.file).split(path.sep).join('/')}:${f.line} ${f.name}`)
    .sort();

const PAGE = 'app/blogs/state-of-ai-agent-security/page.tsx';

/** The page: the quoted text is line 4. */
const TEXT_ONLY = [
  'export default function Page() {',
  '  return (',
  '    <li>',
  '      <span>eval() and new Function()</span>',
  '    </li>',
  '  );',
  '}',
  '',
].join('\n');

/** The same text on line 4, and a button whose onClick calls eval( on line 6. */
const TEXT_AND_CALL = [
  'export default function Page({ code }: { code: string }) {',
  '  return (',
  '    <li>',
  '      <span>eval() and new Function()</span>',
  '      <button',
  '        onClick={() => eval(code)}',
  '      >',
  '        Run',
  '      </button>',
  '    </li>',
  '  );',
  '}',
  '',
].join('\n');

describe('secure --ci on a page whose JSX text names eval() and new Function()', { timeout: 0 }, () => {
  it('as JSON: both names at CRITICAL on line 4, a failing verdict, exit 1', () => {
    const { code, stdout } = run(write({ [PAGE]: TEXT_ONLY }), ['--ci', '--json']);
    const report = JSON.parse(stdout) as Report;
    expect(highAndCritical(report)).toEqual([
      `NEMO-009 critical ${PAGE}:4 Unsafe deserialization: eval()`,
      `NEMO-009 critical ${PAGE}:4 Unsafe deserialization: new Function()`,
    ]);
    expect(report.counts.critical).toBe(2);
    expect(report.counts.high).toBe(0);
    expect(report.verdict).toBe('fail');
    expect(code).toBe(1);
  });

  it('in the printed report: CRITICAL, each name, then the file and line', () => {
    const { code, stdout } = run(write({ [PAGE]: TEXT_ONLY }), ['--ci']);
    const lines = stdout.split('\n');
    for (const name of ['Unsafe deserialization: eval()', 'Unsafe deserialization: new Function()']) {
      const at = lines.findIndex((l) => /\bCRITICAL\s/.test(l) && l.trimEnd().endsWith(name));
      expect(at, stdout).toBeGreaterThanOrEqual(0);
      expect(lines[at + 1].replace(/^\W+/, '').trim()).toBe(`${PAGE}:4`);
    }
    expect(stdout).toContain('Check: NEMO-009');
    expect(code).toBe(1);
  });

  it('with an onClick that calls eval( on line 6: the two findings of line 4 and one at line 6', () => {
    const { code, stdout } = run(write({ [PAGE]: TEXT_AND_CALL }), ['--ci', '--json']);
    const report = JSON.parse(stdout) as Report;
    expect(highAndCritical(report)).toEqual([
      `NEMO-009 critical ${PAGE}:4 Unsafe deserialization: eval()`,
      `NEMO-009 critical ${PAGE}:4 Unsafe deserialization: new Function()`,
      `NEMO-009 critical ${PAGE}:6 Unsafe deserialization: eval()`,
    ]);
    expect(report.counts.critical).toBe(3);
    expect(report.verdict).toBe('fail');
    expect(code).toBe(1);
  });
});
