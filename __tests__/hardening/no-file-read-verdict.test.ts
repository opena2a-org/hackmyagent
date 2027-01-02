/**
 * #1151 — a `secure` run whose checks read no file of the target reaches no
 * verdict.
 *
 * An empty directory scored 98/100, printed `Verdict  Usable with caveats.`
 * and exited 0, while its own Checks line said `0 files read by static
 * checks`. The run is now `Inconclusive` and exits 2.
 *
 * What counts as read is the coverage ledger's record of the static checks and
 * the semantic layer. `filesExamined` alone answers a different question: it
 * leaves out the semantic layer, and it counts a file `--fix` created.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { execFile } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  readNoFileInconclusive,
  readNoFileLines,
  READ_NO_FILE_VERDICT,
  settleSecureExit,
  settledOutcome,
  outboundAllowed,
} from '../../src/hardening/settled-outcome';
import { CoverageLedger } from '../../src/hardening/coverage-ledger';
import { composeVerdictLine } from '../../src/ui/analyst-dissent';
import { assertDistFreshIfPresent, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFreshIfPresent);

const LOW = { checkId: 'GIT-001', name: 'Missing .gitignore', severity: 'low', passed: false, fixable: true };
const HIGH = { checkId: 'CRED-001', name: 'Exposed key', severity: 'high', passed: false, fixable: false };

function result(noFileRead: boolean, findings: any[] = [], extra: any = {}): any {
  return {
    score: 98,
    maxScore: 100,
    findings,
    coverage: { filesExamined: noFileRead ? 0 : 1, ...(noFileRead ? { noFileRead: true } : {}) },
    ...extra,
  };
}

describe('settlement of a run that read no file', () => {
  it.each([['a low finding', [LOW]], ['no finding', []]])('exits 2 with no verdict over %s', (_label, findings) => {
    const r = result(true, findings);
    const s = settledOutcome(r, settleSecureExit(r));
    expect(s.exitCode).toBe(2);
    expect(s.verdict).toBeNull();
    expect(outboundAllowed(s)).toBe(false);
  });

  it('keeps the fail verdict and exit 1 of a high finding, suppressed or not', () => {
    const shown = result(true, [HIGH]);
    const hidden = result(true, [], {
      suppressed: [{ checkId: 'CRED-001', name: 'Exposed key', severity: 'high', count: 1 }],
    });
    for (const r of [shown, hidden]) {
      expect(readNoFileInconclusive(r)).toBe(false);
      expect(settleSecureExit(r)).toBe(1);
      expect(settledOutcome(r, 1).verdict).toBe('fail');
    }
  });

  it('leaves a run that read a file as it was', () => {
    const low = result(false, [LOW]);
    expect(settleSecureExit(low)).toBe(0);
    expect(settledOutcome(low, 0).verdict).toBe('warn');
    expect(settleSecureExit(result(false, [HIGH]))).toBe(1);
    expect(readNoFileLines(low)).toEqual([]);
  });

  it('does not claim a --scan-history run that read a commit', () => {
    expect(settleSecureExit(result(true, [LOW], { history: { commitsScanned: 1, credentialsFound: 0 } }))).toBe(0);
    expect(settleSecureExit(result(true, [LOW], { history: { commitsScanned: 0, credentialsFound: 0 } }))).toBe(2);
  });

  it('gives the reason and a next step that fits the run', () => {
    expect(readNoFileLines(result(true))[0]).toContain('Exit code 2');
    expect(readNoFileLines(result(true))[1]).toContain('Point secure at');
    expect(readNoFileLines(result(true), true)[1]).toContain('without --scan-depth quick');
    // An unread input carries its own fix; the target is the right one.
    const unread = result(true);
    unread.coverage.unreadableInputs = { count: 1, codes: { EACCES: 1 }, directories: 0 };
    expect(readNoFileLines(unread)).toHaveLength(1);
  });
});

describe('CoverageLedger.noFileRead', () => {
  const root = path.resolve('/hma-ledger-root');
  const file = path.join(root, 'a.js');

  it('counts a read no registered check made, without moving filesExamined', () => {
    const ledger = new CoverageLedger(root);
    ledger.beginExamination();
    expect(ledger.noFileRead).toBe(true);
    ledger.noteRead(file);
    expect(ledger.noFileRead).toBe(false);
    expect(ledger.filesExamined).toBe(0);
  });

  it('does not count a setup read, an inspection, a read outside the target or a file a fix created', () => {
    const ledger = new CoverageLedger(root);
    ledger.noteRead(path.join(root, '.hmaignore'));
    ledger.beginExamination();
    ledger.noteInspect(file);
    ledger.noteRead(path.resolve('/hma-elsewhere/b.js'));
    ledger.noteCreatedByFix(path.join(root, '.gitignore'));
    ledger.noteRead(path.join(root, '.gitignore'));
    expect(ledger.noFileRead).toBe(true);
  });
});

describe('composeVerdictLine with the inconclusive sentence', () => {
  it('replaces the band and the coverage-gap sentences and takes the tone off green', () => {
    const out = composeVerdictLine({
      base: { value: 'No security issues detected.', tone: 'good' },
      coverageGapVerdict: 'No issues in what was examined.',
      inconclusiveVerdict: READ_NO_FILE_VERDICT,
      escalations: undefined,
    });
    expect(out).toEqual({ value: READ_NO_FILE_VERDICT, tone: 'warning' });
  });

  it('keeps the unread-input lead in front of it', () => {
    const out = composeVerdictLine({
      base: { value: 'Usable with caveats.', tone: 'warning' },
      inconclusiveVerdict: READ_NO_FILE_VERDICT,
      incompleteLead: 'Incomplete: a.js could not be read (EACCES).',
      escalations: undefined,
    });
    expect(out.value).toBe(`Incomplete: a.js could not be read (EACCES). ${READ_NO_FILE_VERDICT}`);
  });
});

describe('secure on a target its checks read no file in', { timeout: 300_000 }, () => {
  function run(target: string, ...extra: string[]): Promise<{ status: number; stdout: string; stderr: string }> {
    return new Promise((resolve) => {
      execFile(process.execPath, [CLI, 'secure', target, '--ci', '--no-machine-posture', ...extra], {
        encoding: 'utf8',
        timeout: 240_000,
        maxBuffer: 64 * 1024 * 1024,
        env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: tempDir('hma-home-') },
      }, (err, stdout, stderr) => {
        resolve({ status: err ? (typeof err.code === 'number' ? err.code : -1) : 0, stdout, stderr });
      });
    });
  }
  const verdictLine = (out: string) => out.split('\n').find((l) => l.trim().startsWith('Verdict')) ?? '';
  const parse = (out: string) => JSON.parse(out.slice(out.indexOf('{')));

  it('an empty directory: Inconclusive, the reason on stderr, exit 2, on every format', async () => {
    const dir = tempDir('hma-empty-');
    const [text, json, sarif, floor] = await Promise.all([
      run(dir, '--static-only'),
      run(dir, '--static-only', '--json'),
      run(dir, '--static-only', '--format', 'sarif'),
      run(dir, '--static-only', '--fail-below', '100'),
    ]);
    expect(verdictLine(text.stdout)).toContain(READ_NO_FILE_VERDICT);
    expect(text.stdout).not.toContain('Usable with caveats');
    expect(text.stdout).toContain('GIT-001');
    const doc = parse(json.stdout);
    expect(doc.verdict).toBeNull();
    expect(doc.exitCode).toBe(2);
    expect(doc.coverage.noFileRead).toBe(true);
    for (const r of [text, json, sarif, floor]) {
      expect(r.stderr.split('No check read a file the target holds')).toHaveLength(2);
      expect(r.status).toBe(2);
    }
  });

  it('--fix does not satisfy the rule with the file it created', async () => {
    const dir = tempDir('hma-fix-');
    const r = await run(dir, '--static-only', '--fix', '--json');
    expect(fs.existsSync(path.join(dir, '.gitignore'))).toBe(true);
    const doc = parse(r.stdout);
    expect(doc.coverage.filesExamined).toBeGreaterThan(0);
    expect(doc.verdict).toBeNull();
    expect(r.status).toBe(2);
  });

  it('a tree only the semantic layer read keeps its verdict and exit 0', async () => {
    const dir = tempDir('hma-quick-');
    fs.writeFileSync(path.join(dir, 'index.js'), 'const x = 1;\nmodule.exports = x;\n');
    fs.writeFileSync(path.join(dir, 'package.json'), '{"name":"x","version":"1.0.0"}\n');
    const [semantic, neither] = await Promise.all([
      run(dir, '--scan-depth', 'quick', '--json'),
      run(dir, '--scan-depth', 'quick', '--static-only', '--json'),
    ]);
    const doc = parse(semantic.stdout);
    expect(doc.coverage.filesExamined).toBe(0);
    expect(doc.coverage).not.toHaveProperty('noFileRead');
    expect(doc.verdict).toBe('warn');
    expect(semantic.status).toBe(0);
    // The same tree with the semantic layer off: package.json is read for the
    // project type only, and no check read anything.
    expect(parse(neither.stdout).verdict).toBeNull();
    expect(neither.stderr).toContain('without --scan-depth quick');
    expect(neither.status).toBe(2);
  });

  it('a directory whose files the checks read keeps its band and exit 0', async () => {
    const dir = tempDir('hma-read-');
    fs.writeFileSync(path.join(dir, 'package.json'), '{"name":"x","version":"1.0.0"}\n');
    const r = await run(dir, '--static-only', '--json');
    expect(parse(r.stdout).verdict).toBe('warn');
    expect(r.status).toBe(0);
  });
});
