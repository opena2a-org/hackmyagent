/**
 * #1111 — three output corrections from a fresh-install walkthrough.
 *
 * Measured before the change, on the built CLI:
 *   - `secure <dir with no .gitignore>` printed `Missing .gitignore in
 *     .gitignore.` on its Verdict line, placing the finding in a file that is
 *     not there;
 *   - the `secure` Findings table printed `Prompt Security` and `Credential
 *     Protection` beside `skill`, `git` and `config`;
 *   - `secure-nemoclaw` printed `Checks: 53 total | 60 issues | 0 passed`
 *     while `--json` said `totalChecks: 60`.
 *
 * Each test also holds what the correction leaves as it was: the GIT-001
 * finding with its file and severity, the per-severity counts of the table,
 * and the issue count of `secure-nemoclaw`.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { categoryTableLabel } from '../../src/ui/category-label';
import { verdictNamesFile } from '../../src/ui/verdict-lead-location';
import { checksLine, partitionChecks } from '../../src/ui/check-counts';

beforeAll(assertDistFresh);

const OPENCLAW_FIXTURE = resolve(__dirname, '../../test-fixtures/insecure-openclaw');

function cli(args: string[]): { stdout: string; stderr: string; status: number | null } {
  const home = tempDir('hma-1111-home-');
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: home,
    OPENA2A_HOME: join(home, '.opena2a'),
    OPENA2A_TELEMETRY: 'off',
    NO_COLOR: '1',
    FORCE_COLOR: '0',
  };
  delete env.ANTHROPIC_API_KEY;
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', timeout: 240_000, env });
  return { stdout: r.stdout ?? '', stderr: r.stderr ?? '', status: r.status };
}

function lineOf(out: string, label: string): string | undefined {
  return out.split('\n').find((l) => l.trimStart().startsWith(label));
}

/** A Findings table row: its label and its `N crit, N high, N med, N low` counts. */
function tableRows(out: string): Array<{ label: string; counts: string }> {
  const rows: Array<{ label: string; counts: string }> = [];
  for (const line of out.split('\n')) {
    const m = /^\s*│ (.+?)\s+((?:\d+ (?:crit|high|med|low)(?:, )?)+)/.exec(line);
    if (m) rows.push({ label: m[1], counts: m[2] });
  }
  return rows;
}

describe('#1111 the Findings table label of a category', () => {
  it('spells a title-case category in lower case with hyphens', () => {
    expect(categoryTableLabel('Prompt Security')).toBe('prompt-security');
    expect(categoryTableLabel('Credential Protection')).toBe('credential-protection');
    expect(categoryTableLabel('Agent-to-Agent Security')).toBe('agent-to-agent-security');
    expect(categoryTableLabel('Monitoring & Response')).toBe('monitoring-and-response');
  });

  it('returns a category already in that form as it is', () => {
    for (const c of ['git', 'prompt-security', 'claude-code', 'scope_expansion', 'mcp-config']) {
      expect(categoryTableLabel(c)).toBe(c);
    }
  });

  it('gives two spellings of one category the same label', () => {
    expect(categoryTableLabel('Prompt Security')).toBe(categoryTableLabel('prompt-security'));
  });
});

describe('#1111 the file after the lead finding on the Verdict line', () => {
  it('is left off for GIT-001 and kept for every other check', () => {
    expect(verdictNamesFile('GIT-001')).toBe(false);
    for (const id of ['GIT-002', 'GIT-003', 'CONFIG-002', 'CRED-001', 'DEP-001', 'git-001', '', undefined]) {
      expect(verdictNamesFile(id), String(id)).toBe(true);
    }
  });
});

describe('#1111 the secure-nemoclaw counts', () => {
  const issue = { checkId: 'NEMO-001', severity: 'high' as const, passed: false };
  const pass = { checkId: 'NEMO-002', severity: 'low' as const, passed: true };
  const absent = { checkId: 'DEP-001', notApplicable: { subject: 'package.json', reason: 'none' } };

  it('counts each record once: an issue, a pass, or not applicable', () => {
    const p = partitionChecks([issue, pass, absent, issue]);
    expect(p.issues).toEqual([issue, issue]);
    expect(p.passed).toEqual([pass]);
    expect(p.notApplicable).toEqual([absent]);
    expect(p.issues.length + p.passed.length + p.notApplicable.length).toBe(4);
  });

  it('keeps a failed record with a severity an issue, whatever else it carries', () => {
    const both = { ...issue, notApplicable: { subject: 'x', reason: 'y' } };
    expect(partitionChecks([both]).issues).toEqual([both]);
  });

  it('prints a total that is the sum of the counts beside it', () => {
    expect(checksLine({ issues: 60, passed: 0, notApplicable: 0 })).toBe('Checks: 60 total | 60 issues | 0 passed');
    expect(checksLine({ issues: 1, passed: 2, notApplicable: 0 })).toBe('Checks: 3 total | 1 issue | 2 passed');
    expect(checksLine({ issues: 2, passed: 1, notApplicable: 3 })).toBe('Checks: 6 total | 2 issues | 1 passed | 3 not applicable');
  });
});

describe('#1111 output wording on the built CLI', { timeout: 600_000 }, () => {
  it('the Verdict reads "Missing .gitignore." and the finding keeps its file and severity', () => {
    const dir = tempDir('hma-1111-gi-');
    writeFileSync(join(dir, 'index.js'), 'console.log(1);\n');
    const r = cli(['secure', dir]);
    const verdict = lineOf(r.stdout, 'Verdict');
    expect(verdict, r.stdout).toBeDefined();
    expect(verdict).toContain(' Missing .gitignore. ');
    expect(verdict).not.toContain('in .gitignore');
    // The finding is listed under the Verdict with the file it names.
    const lines = r.stdout.split('\n');
    const at = lines.findIndex((l) => /│ LOW\s+Missing \.gitignore\s*$/.test(l));
    expect(at, r.stdout).toBeGreaterThan(-1);
    expect(lines[at + 1].trim()).toBe('│ .gitignore');
    // And `--json` carries it as before.
    const json = JSON.parse(cli(['secure', dir, '--json']).stdout);
    const git001 = json.findings.filter((f: { checkId: string }) => f.checkId === 'GIT-001');
    expect(git001).toHaveLength(1);
    expect(git001[0]).toMatchObject({ file: '.gitignore', severity: 'low', passed: false, name: 'Missing .gitignore' });
  });

  it('the Findings table spells every category in lower case and keeps its counts', () => {
    const r = cli(['secure', OPENCLAW_FIXTURE]);
    const rows = tableRows(r.stdout);
    expect(rows.length, r.stdout).toBe(8);
    for (const row of rows) {
      expect(row.label, row.label).toBe(row.label.toLowerCase());
      expect(row.label, row.label).not.toMatch(/\s/);
    }
    const byLabel = new Map(rows.map((row) => [row.label, row.counts.trim()]));
    expect(byLabel.get('prompt-security')).toBe('6 high');
    expect(byLabel.get('credential-protection')).toBe('3 high');
    expect(byLabel.get('skill')).toBe('7 crit, 1 high, 13 med');
    expect(byLabel.get('git')).toBe('1 crit, 1 low');
    expect(r.stdout).not.toContain('│ Prompt Security');
    expect(r.stdout).not.toContain('│ Credential Protection');
    // The severity totals above the table are the ones the rows are taken from.
    expect(r.stdout).toMatch(/22 critical\s+16 high\s+21 medium\s+1 low/);
    // GIT-003 names a file that exists, so the Verdict still gives its location.
    expect(lineOf(r.stdout, 'Verdict')).toContain('.env Not Ignored in .env');
  });

  it('the secure-nemoclaw Checks line gives the total --json reports, and the counts sum to it', () => {
    const text = cli(['secure-nemoclaw', OPENCLAW_FIXTURE]);
    const json = JSON.parse(cli(['secure-nemoclaw', OPENCLAW_FIXTURE, '--json']).stdout);
    const m = /^Checks: (\d+) total \| (\d+) issues? \| (\d+) passed(?: \| (\d+) not applicable)?$/m.exec(text.stdout);
    expect(m, text.stdout).not.toBeNull();
    const [total, issues, passed, notApplicable] = [m![1], m![2], m![3], m![4] ?? '0'].map(Number);
    expect(total).toBe(json.totalChecks);
    expect(issues).toBe(json.issues);
    expect(passed).toBe(json.passed);
    expect(notApplicable).toBe(json.notApplicable);
    expect(issues + passed + notApplicable).toBe(total);
    // Every record of the list is counted, and every issue is listed.
    expect(json.totalChecks).toBe(json.findings.length);
    expect(json.issues).toBe(60);
    const listed = text.stdout.split('\n').filter((l) => /^\S+ \[[A-Za-z0-9_-]+\] (Critical|High|Medium|Low)$/.test(l));
    expect(listed).toHaveLength(json.issues);
    expect(text.status).toBe(1);
  });
});
