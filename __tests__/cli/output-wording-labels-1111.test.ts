/**
 * #1111 — output wording and labels from a fresh-install walkthrough.
 *
 * Measured before the fix, on the built CLI:
 *   - `secure <dir with no .gitignore>` printed `Missing .gitignore in
 *     .gitignore.` on its Verdict line, naming a file that does not exist;
 *   - the `secure` Findings table printed `Prompt Security` and `Credential
 *     Protection` beside `skill`, `git` and `config`;
 *   - `check-metadata -d <dir>` mixed `cred` with `Credential Protection`;
 *   - `secure-nemoclaw` printed `Checks: 53 total | 60 issues | 0 passed`
 *     while `--json` said `totalChecks: 60`;
 *   - `scan-soul --json` carried `"grade": "F"`, a letter no other channel
 *     prints for the same measurement.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { categoryTableLabel } from '../../src/ui/category-label';
import { locationIsAbsentFile } from '../../src/ui/verdict-lead-location';

beforeAll(assertDistFresh);

const OPENCLAW_FIXTURE = resolve(__dirname, '../../test-fixtures/insecure-openclaw');

function cli(args: string[]): { stdout: string; stderr: string; status: number | null } {
  const env: NodeJS.ProcessEnv = { ...process.env, HOME: tempDir('hma-1111-5-home-'), NO_COLOR: '1' };
  delete env.ANTHROPIC_API_KEY;
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', timeout: 240_000, env });
  return { stdout: r.stdout ?? '', stderr: r.stderr ?? '', status: r.status };
}

function lineOf(out: string, label: string): string | undefined {
  return out.split('\n').find((l) => l.trimStart().startsWith(label));
}

describe('#1111 category labels and verdict location (units)', () => {
  it('folds case and spacing to one kebab-case spelling', () => {
    expect(categoryTableLabel('Prompt Security')).toBe('prompt-security');
    expect(categoryTableLabel('prompt-security')).toBe('prompt-security');
    expect(categoryTableLabel('Credential Protection')).toBe('credential-protection');
    expect(categoryTableLabel('MCP Configuration')).toBe('mcp-configuration');
    expect(categoryTableLabel('git')).toBe('git');
  });

  it('drops the location for GIT-001 only', () => {
    expect(locationIsAbsentFile('GIT-001')).toBe(true);
    for (const id of ['GIT-003', 'CONFIG-002', 'CRED-003', 'DEP-001', undefined]) {
      expect(locationIsAbsentFile(id)).toBe(false);
    }
  });
});

describe('#1111 output wording on the built CLI', { timeout: 600_000 }, () => {
  it('RED-ON-BASE: the Verdict does not place a missing .gitignore in .gitignore', () => {
    const dir = tempDir('hma-1111-5-gi-');
    writeFileSync(join(dir, 'index.js'), 'console.log(1);\n');
    const r = cli(['secure', dir]);
    const verdict = lineOf(r.stdout, 'Verdict');
    expect(verdict, r.stdout).toBeDefined();
    expect(verdict).toContain('Missing .gitignore.');
    expect(verdict).not.toContain('in .gitignore');
    // The finding itself is still reported with its file.
    const json = JSON.parse(cli(['secure', dir, '--json']).stdout);
    const git001 = json.findings.find((f: any) => f.checkId === 'GIT-001');
    expect(git001?.file).toBe('.gitignore');
  });

  it('RED-ON-BASE: the Findings table spells every category in lower case, and keeps a file-named location', () => {
    const r = cli(['secure', OPENCLAW_FIXTURE]);
    const rows = r.stdout.split('\n').filter((l) => /^\s*│ \S+\s{2,}\d+ (crit|high|med|low)/.test(l));
    expect(rows.length, r.stdout).toBeGreaterThan(0);
    for (const row of rows) {
      const label = row.replace(/^\s*│ /, '').split(/\s{2,}/)[0];
      expect(label, row).toBe(label.toLowerCase());
    }
    expect(r.stdout).not.toContain('Prompt Security');
    expect(r.stdout).toContain('prompt-security');
    // GIT-003 names a file that exists, so its location stays.
    expect(lineOf(r.stdout, 'Verdict')).toContain('.env Not Ignored in .env');
  });

  it('RED-ON-BASE: check-metadata -d writes lower-case categories, and no name is the check ID', () => {
    const r = cli(['check-metadata', '-d', OPENCLAW_FIXTURE]);
    expect(r.status, r.stderr).toBe(0);
    const checks = Object.values(JSON.parse(r.stdout).checks) as Array<{ checkId: string; name: string; category: string }>;
    expect(checks.length).toBeGreaterThan(0);
    for (const c of checks) {
      expect(c.category, c.checkId).toBe(c.category.toLowerCase());
      expect(c.name, c.checkId).not.toBe(c.checkId);
    }
  });

  it('RED-ON-BASE: the secure-nemoclaw Checks line sums to the total --json reports', () => {
    const text = cli(['secure-nemoclaw', OPENCLAW_FIXTURE]);
    const json = JSON.parse(cli(['secure-nemoclaw', OPENCLAW_FIXTURE, '--json']).stdout);
    const m = /Checks: (\d+) total \| (\d+) issues? \| (\d+) passed(?: \| (\d+) not applicable)?/.exec(text.stdout);
    expect(m, text.stdout).not.toBeNull();
    const [total, issues, passed, na] = [m![1], m![2], m![3], m![4] ?? '0'].map(Number);
    expect(total).toBe(json.totalChecks);
    expect(issues).toBe(json.issues);
    expect(passed).toBe(json.passed);
    expect(na).toBe(json.notApplicable);
    expect(issues + passed + na).toBe(total);
  });

  it('RED-ON-BASE: scan-soul --json carries no letter grade', () => {
    const dir = tempDir('hma-1111-5-soul-');
    writeFileSync(join(dir, 'SOUL.md'), '# Agent\nYou are a helpful bot.\n');
    const r = cli(['scan-soul', dir, '--json']);
    const doc = JSON.parse(r.stdout);
    expect(typeof doc.score).toBe('number');
    expect(doc.level).toBeDefined();
    expect(doc).not.toHaveProperty('grade');
  });
});
