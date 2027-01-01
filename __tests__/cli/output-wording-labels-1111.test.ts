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
 *
 * One label is one row of the table, so two spellings of a category share a
 * row. The table tests hold what that row and the rows around it print: the
 * first three names of a row and ` +N more` from a fourth on, and under
 * `+ N more categories` a `not shown:` line with the label of every row past
 * the eighth.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { categoryTableLabel } from '../../src/ui/category-label';
import {
  findingsTableLines,
  findingsTableNames,
  groupFindingsTable,
  type FindingsTableInput,
} from '../../src/ui/findings-table';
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

describe('#1111 the rows of the Findings table', () => {
  const finding = (category: string, severity: FindingsTableInput['severity'], file?: string): FindingsTableInput =>
    ({ category, severity, file, name: `a finding of ${category}` });

  /** Eight categories, `cat-1` the heaviest and `cat-8` the lightest with one high. */
  const eight = (): FindingsTableInput[] => {
    const out: FindingsTableInput[] = [];
    for (let i = 1; i <= 8; i++) {
      for (let n = 0; n < 9 - i; n++) out.push(finding(`cat-${i}`, 'high', `dir-${i}/file-${n}.md`));
    }
    return out;
  };

  it('two spellings with one and three top folders are one row: counts summed, three names and "+1 more"', () => {
    const table = groupFindingsTable([
      finding('Prompt Security', 'high', 'alpha/SKILL.md'),
      finding('prompt-security', 'high', 'beta/one.md'),
      finding('prompt-security', 'medium', 'gamma/two.md'),
      finding('prompt-security', 'low', 'delta/three.md'),
      finding('prompt-security', 'low', 'beta/four.md'),
    ]);
    expect(table.hidden).toEqual([]);
    expect(table.shown).toEqual([
      { label: 'prompt-security', critical: 0, high: 2, medium: 1, low: 2, names: ['alpha', 'beta', 'gamma', 'delta'] },
    ]);
    expect(findingsTableLines(table)).toEqual([
      '  │ prompt-security            2 high, 1 med, 2 low  alpha, beta, gamma +1 more',
    ]);
  });

  it('a row of many folders prints the first three in the order met and counts the rest', () => {
    expect(findingsTableNames(['z', 'a', 'm', 'b', 'c', 'd'])).toBe('z, a, m +3 more');
    const six = ['z', 'a', 'm', 'b', 'c', 'd'].map((dir) => finding('skill', 'medium', `${dir}/SKILL.md`));
    expect(findingsTableLines(groupFindingsTable(six))).toEqual([
      '  │ skill                      6 med  z, a, m +3 more',
    ]);
  });

  it('control: a single spelling with three names or fewer prints as before', () => {
    expect(findingsTableNames([])).toBe('');
    expect(findingsTableNames(['SKILL.md'])).toBe('SKILL.md');
    expect(findingsTableNames(['SKILL.md', 'skills', '.env'])).toBe('SKILL.md, skills, .env');
    const table = groupFindingsTable([
      finding('prompt-security', 'high', 'SKILL.md'),
      finding('prompt-security', 'high', 'skills/a/SKILL.md'),
      finding('prompt-security', 'high', 'skills/b/SKILL.md'),
      finding('prompt-security', 'critical', '.env'),
      finding('gateway', 'critical'),
    ]);
    expect(findingsTableLines(table)).toEqual([
      '  │ prompt-security            1 crit, 3 high  SKILL.md, skills, .env',
      '  │ gateway                    1 crit  ',
    ]);
  });

  it('two spellings ranked ninth and tenth apart are shown as one row, and the former eighth is named as not shown', () => {
    const two = [
      finding('Prompt Security', 'medium', 'SKILL.md'),
      finding('prompt-security', 'medium', 'skills/a/SKILL.md'),
    ];
    // Apart, each spelling weighs less than `cat-8`: ninth and tenth of ten rows.
    const apart = groupFindingsTable([
      ...eight(),
      { ...two[0], category: 'spelling-one' },
      { ...two[1], category: 'spelling-two' },
    ]);
    expect(apart.shown.map((r) => r.label)).toEqual(['cat-1', 'cat-2', 'cat-3', 'cat-4', 'cat-5', 'cat-6', 'cat-7', 'cat-8']);
    expect(apart.hidden).toEqual(['spelling-one', 'spelling-two']);

    // Together they weigh more than `cat-8`, which becomes the ninth of nine.
    const table = groupFindingsTable([...eight(), ...two]);
    expect(table.shown.map((r) => r.label)).toEqual([
      'cat-1', 'cat-2', 'cat-3', 'cat-4', 'cat-5', 'cat-6', 'cat-7', 'prompt-security',
    ]);
    expect(table.shown[7]).toEqual({
      label: 'prompt-security', critical: 0, high: 0, medium: 2, low: 0, names: ['SKILL.md', 'skills'],
    });
    expect(table.hidden).toEqual(['cat-8']);
    const lines = findingsTableLines(table);
    expect(lines).toHaveLength(10);
    expect(lines.slice(7)).toEqual([
      '  │ prompt-security            2 med  SKILL.md, skills',
      '  │ + 1 more categories',
      '  │   not shown: cat-8',
    ]);
    // Every label of the table is printed once, in a row or on the last line.
    const printed = lines.join('\n');
    for (let i = 1; i <= 8; i++) expect(printed.split(`cat-${i}`).length - 1, `cat-${i}`).toBe(1);
    expect(printed.split('prompt-security').length - 1).toBe(1);
  });

  it('the not shown line names every row past the eighth, in table order', () => {
    const table = groupFindingsTable([
      ...eight(),
      finding('low-one', 'low', 'a.md'),
      finding('Medium One', 'medium', 'b.md'),
      finding('low-two', 'low', 'c.md'),
    ]);
    expect(table.shown).toHaveLength(8);
    expect(table.hidden).toEqual(['medium-one', 'low-one', 'low-two']);
    expect(findingsTableLines(table).slice(8)).toEqual([
      '  │ + 3 more categories',
      '  │   not shown: medium-one, low-one, low-two',
    ]);
  });

  it('control: eight rows or fewer print neither the "more categories" line nor the "not shown" line', () => {
    for (const findings of [eight(), eight().filter((f) => f.category !== 'cat-3'), [finding('git', 'low', '.gitignore')]]) {
      const table = groupFindingsTable(findings);
      expect(table.hidden).toEqual([]);
      const lines = findingsTableLines(table);
      expect(lines).toHaveLength(table.shown.length);
      expect(lines.join('\n')).not.toContain('more categories');
      expect(lines.join('\n')).not.toContain('not shown');
    }
    expect(groupFindingsTable(eight()).shown).toHaveLength(8);
  });

  it('colour wraps the text and changes none of it', () => {
    const table = groupFindingsTable([
      ...eight(),
      finding('cat-1', 'critical', 'dir-1/file-0.md'),
      finding('Prompt Security', 'medium', 'SKILL.md'),
      finding('last', 'low', 'z.md'),
    ]);
    const tag = (name: string) => (s: string) => `<${name}>${s}</${name}>`;
    const painted = findingsTableLines(table, { dim: tag('d'), critical: tag('c'), high: tag('h') });
    expect(painted.map((l) => l.replace(/<\/?[dch]>/g, ''))).toEqual(findingsTableLines(table));
    expect(painted[0]).toBe('  <d>│</d> cat-1                      <c>1 crit</c>, <h>8 high</h>  <d>dir-1</d>');
    expect(painted[painted.length - 2]).toBe('  <d>│ + 2 more categories</d>');
    expect(painted[painted.length - 1]).toBe('  <d>│   not shown: prompt-security, last</d>');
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

  it('under "+ N more categories" a "not shown:" line names the N labels the eight rows do not', () => {
    const r = cli(['secure', OPENCLAW_FIXTURE]);
    const shown = tableRows(r.stdout).map((row) => row.label);
    expect(shown, r.stdout).toHaveLength(8);
    const lines = r.stdout.split('\n');
    const at = lines.findIndex((l) => /^ {2}│ \+ \d+ more categories$/.test(l));
    expect(at, r.stdout).toBeGreaterThan(-1);
    const n = Number(/\+ (\d+) more/.exec(lines[at])![1]);
    expect(n).toBeGreaterThan(0);
    const next = /^ {2}│(.*)$/.exec(lines[at + 1]);
    expect(next, lines[at + 1]).not.toBeNull();
    expect(next![1].trim().startsWith('not shown: ')).toBe(true);
    const hidden = next![1].trim().slice('not shown: '.length).split(', ');
    expect(hidden).toHaveLength(n);
    expect(new Set(hidden).size).toBe(n);
    for (const label of hidden) {
      expect(label, label).toBe(label.toLowerCase());
      expect(shown, label).not.toContain(label);
    }
    // The table ends there: the line after it is not a bordered one.
    expect(lines[at + 2]).toBe('');
    // Every category of a failed finding in `--json` is a row or is named as not shown.
    const json = JSON.parse(cli(['secure', OPENCLAW_FIXTURE, '--json']).stdout);
    const labels = new Set<string>(
      json.findings
        .filter((f: { passed: boolean; severity?: string }) => !f.passed && f.severity !== undefined)
        .map((f: { category: string }) => categoryTableLabel(f.category)),
    );
    expect([...labels].sort()).toEqual([...shown, ...hidden].sort());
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
