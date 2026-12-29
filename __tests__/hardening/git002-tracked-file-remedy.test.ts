/**
 * GIT-002 names a remedy that works for the case it reports.
 *
 * GIT-002 fires in two cases: `.gitignore` is missing an expected pattern, or
 * a key or secrets file would be committed although every pattern is there
 * (git tracks the file already, or a rule re-includes it). `secure --fix`
 * adds missing patterns and does nothing else, so in the second case it
 * writes nothing; the record all the same said `fixable: true` and
 * `fix: hackmyagent secure --fix`.
 *
 * With no pattern missing the record is now `fixable: false`, its `fix` is
 * `git rm --cached <file>`, and its guidance names that command for each file
 * and the `.hmaignore` line `<file>:GIT-002 # <reason>` for a file meant to
 * be tracked (the format refuses a `<path>:<CHECK-ID>` rule with no reason).
 * With a pattern missing the record is as before.
 */
import { describe, it, expect } from 'vitest';
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';
import { gitFreeEnv, initThrowawayRepo } from '../helpers/throwaway-repo';

const COMPLETE_GITIGNORE = '.env\nsecrets.json\n*.pem\n*.key\n';
const SCAN_TIMEOUT = 60_000;

function git(dir: string, ...args: string[]): string {
  return execFileSync('git', ['-C', dir, ...args], {
    env: gitFreeEnv(), encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
  });
}

/** Run a command the report cites, as a reader would paste it, in `dir`. */
function paste(dir: string, command: string): void {
  execFileSync('/bin/sh', ['-c', command], { cwd: dir, env: gitFreeEnv(), stdio: 'ignore' });
}

/**
 * A git repository whose `.gitignore` is `gitignore`, with every file of
 * `tracked` committed (forced past the ignore rules, as a file committed
 * before its pattern was added is).
 */
function repo(opts: { gitignore: string; tracked: string[] }): string {
  const dir = tempDir('hma-git002-tracked-');
  initThrowawayRepo(dir);
  writeFileSync(path.join(dir, 'package.json'), '{"name":"p","version":"1.0.0"}\n');
  writeFileSync(path.join(dir, '.gitignore'), opts.gitignore);
  for (const rel of opts.tracked) {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), 'not a real key\n');
  }
  git(dir, 'add', '-f', '--', '.gitignore', 'package.json', ...opts.tracked);
  git(dir, 'commit', '-q', '-m', 'fixture');
  return dir;
}

async function git002(dir: string, options: { autoFix?: boolean; dryRun?: boolean } = {}) {
  const result = await new HardeningScanner().scan({ targetDir: dir, autoFix: false, ...options });
  return {
    result,
    failed: result.findings.filter((f) => f.checkId === 'GIT-002' && !f.passed),
    outOfScope: (result.outOfScope ?? []).filter((r) => r.checkId === 'GIT-002'),
  };
}

describe('GIT-002 with no pattern missing: one tracked key file', () => {
  it('is high, not fixable, and its fix is git rm --cached on the file', async () => {
    const dir = repo({ gitignore: COMPLETE_GITIGNORE, tracked: ['certs/server.key'] });
    const { failed } = await git002(dir);
    expect(failed).toHaveLength(1);
    expect(failed[0].severity).toBe('high');
    expect(failed[0].file).toBe('.gitignore');
    expect(failed[0].details?.files).toEqual(['certs/server.key']);
    expect(failed[0].fixable).toBe(false);
    expect(failed[0].fix).toBe('git rm --cached certs/server.key');
  }, SCAN_TIMEOUT);

  it('does not cite secure --fix in its fix or its guidance', async () => {
    const dir = repo({ gitignore: COMPLETE_GITIGNORE, tracked: ['certs/server.key'] });
    const { failed } = await git002(dir);
    expect(failed).toHaveLength(1);
    expect(failed[0].fix).not.toContain('secure --fix');
    expect(failed[0].guidance).not.toContain('secure --fix');
  }, SCAN_TIMEOUT);

  it('names git rm --cached <file> and the .hmaignore line <file>:GIT-002 in its guidance', async () => {
    const dir = repo({ gitignore: COMPLETE_GITIGNORE, tracked: ['certs/server.key'] });
    const { failed } = await git002(dir);
    expect(failed).toHaveLength(1);
    expect(failed[0].guidance).toContain('git rm --cached certs/server.key');
    expect(failed[0].guidance).toContain('certs/server.key:GIT-002 # <reason>');
    // One line: the text report prints the first line of a guidance and of a fix.
    expect(failed[0].guidance).not.toContain('\n');
    expect(failed[0].fix).not.toContain('\n');
  }, SCAN_TIMEOUT);

  it('the command it names clears the finding once it is run', async () => {
    const dir = repo({ gitignore: COMPLETE_GITIGNORE, tracked: ['certs/server.key'] });
    const before = await git002(dir);
    expect(before.failed).toHaveLength(1);
    paste(dir, before.failed[0].fix as string);
    expect(git(dir, 'ls-files', '--', 'certs/server.key')).toBe('');
    const after = await git002(dir);
    expect(after.failed).toEqual([]);
    expect(after.outOfScope).toEqual([]);
  }, SCAN_TIMEOUT);

  it('the .hmaignore line it names puts the file out of scope at high, with the rule that did it', async () => {
    const dir = repo({ gitignore: COMPLETE_GITIGNORE, tracked: ['certs/server.key'] });
    const before = await git002(dir);
    expect(before.failed).toHaveLength(1);
    // The line as the guidance spells it, with a reason written in its place.
    const named = /certs\/server\.key:GIT-002 # <reason>/.exec(before.failed[0].guidance as string);
    expect(named).not.toBeNull();
    writeFileSync(path.join(dir, '.hmaignore'), `${named![0].replace('<reason>', 'the test certificate')}\n`);
    const { failed, outOfScope } = await git002(dir);
    expect(failed).toEqual([]);
    expect(outOfScope.map((r) => [r.severity, r.suppressedBy])).toEqual([['high', 'hmaignore-path-check']]);
  }, SCAN_TIMEOUT);

  it('secure --fix leaves it unfixed and writes nothing to .gitignore', async () => {
    const dir = repo({ gitignore: COMPLETE_GITIGNORE, tracked: ['certs/server.key'] });
    const { result, failed } = await git002(dir, { autoFix: true });
    expect(failed).toHaveLength(1);
    expect(failed[0].fixable).toBe(false);
    expect(failed[0].fixed).toBe(false);
    expect(git(dir, 'status', '--porcelain', '--', '.gitignore')).toBe('');
    expect((result.allFindings ?? []).filter((f) => f.checkId === 'GIT-002' && f.fixed)).toEqual([]);
  }, SCAN_TIMEOUT);

  it('a dry run of --fix does not list it as a change it would make', async () => {
    const dir = repo({ gitignore: COMPLETE_GITIGNORE, tracked: ['certs/server.key'] });
    const { failed } = await git002(dir, { autoFix: true, dryRun: true });
    expect(failed).toHaveLength(1);
    expect(failed[0].wouldFix).not.toBe(true);
  }, SCAN_TIMEOUT);
});

describe('GIT-002 with no pattern missing: more than one file, and names that need care', () => {
  it('names a command and an .hmaignore line for each of two tracked files', async () => {
    const dir = repo({ gitignore: COMPLETE_GITIGNORE, tracked: ['certs/server.key', 'deploy/ca.pem'] });
    const { failed } = await git002(dir);
    expect(failed).toHaveLength(1);
    expect(failed[0].fixable).toBe(false);
    for (const file of ['certs/server.key', 'deploy/ca.pem']) {
      expect(failed[0].guidance).toContain(`git rm --cached ${file}`);
      expect(failed[0].guidance).toContain(`${file}:GIT-002 # <reason>`);
      expect(failed[0].fix).toContain(`git rm --cached ${file}`);
    }
    expect(failed[0].fix).not.toContain('secure --fix');
    paste(dir, failed[0].fix as string);
    expect((await git002(dir)).failed).toEqual([]);
  }, SCAN_TIMEOUT);

  it('quotes a name with a space in the command, and the command untracks that file', async () => {
    const dir = repo({ gitignore: COMPLETE_GITIGNORE, tracked: ['old keys/server.key'] });
    const { failed } = await git002(dir);
    expect(failed).toHaveLength(1);
    expect(failed[0].fix).toBe("git rm --cached 'old keys/server.key'");
    expect(failed[0].guidance).toContain("git rm --cached 'old keys/server.key'");
    paste(dir, failed[0].fix as string);
    expect(git(dir, 'ls-files', '--', 'old keys/server.key')).toBe('');
  }, SCAN_TIMEOUT);

  it('names no .hmaignore line for a file whose name the line cannot carry, and says so', async () => {
    // `*` in an `.hmaignore` path is a pattern: the line `certs/a*.key:GIT-002`
    // would cover `certs/ab.key` as well, so it is not offered as this file's.
    const dir = repo({ gitignore: COMPLETE_GITIGNORE, tracked: ['certs/a*.key'] });
    const { failed } = await git002(dir);
    expect(failed).toHaveLength(1);
    expect(failed[0].details?.files).toEqual(['certs/a*.key']);
    expect(failed[0].fix).toBe("git rm --cached 'certs/a*.key'");
    expect(failed[0].guidance).not.toContain('certs/a*.key:GIT-002');
    expect(failed[0].guidance).toContain('a line of the form <path>:GIT-002 # <reason>');
  }, SCAN_TIMEOUT);

  it('gives no command for a name that cannot be shown truthfully, and says so', async () => {
    const hidden = 'certs/a\u202Eb.key';
    const dir = repo({ gitignore: COMPLETE_GITIGNORE, tracked: [hidden] });
    const { failed } = await git002(dir);
    expect(failed).toHaveLength(1);
    expect(failed[0].details?.files).toEqual([hidden]);
    expect(failed[0].fixable).toBe(false);
    expect(failed[0].fix).not.toContain('secure --fix');
    expect(failed[0].fix).not.toContain(hidden);
    expect(failed[0].fix).toContain('cannot be shown truthfully');
    expect(failed[0].guidance).not.toContain(`${hidden}:GIT-002`);
    expect(failed[0].guidance).not.toContain(`git rm --cached ${hidden}`);
  }, SCAN_TIMEOUT);
});

describe('GIT-002 with no pattern missing: a file a .gitignore rule re-includes', () => {
  it('is not fixable and names the same remedy, in a tree that is not a git repository', async () => {
    const dir = tempDir('hma-git002-reincluded-');
    writeFileSync(path.join(dir, 'package.json'), '{"name":"p","version":"1.0.0"}\n');
    writeFileSync(path.join(dir, '.gitignore'), `${COMPLETE_GITIGNORE}!certs/server.key\n`);
    mkdirSync(path.join(dir, 'certs'));
    writeFileSync(path.join(dir, 'certs', 'server.key'), 'not a real key\n');
    const { failed } = await git002(dir);
    expect(failed).toHaveLength(1);
    expect(failed[0].severity).toBe('high');
    expect(failed[0].fixable).toBe(false);
    expect(failed[0].fix).toBe('git rm --cached certs/server.key');
    expect(failed[0].guidance).toContain('certs/server.key:GIT-002 # <reason>');
    expect(failed[0].guidance).toContain('remove that rule');
  }, SCAN_TIMEOUT);
});

describe('GIT-002 with a pattern missing keeps secure --fix', () => {
  it('no sensitive file present: low, fixable, fix is secure --fix', async () => {
    const dir = repo({ gitignore: 'node_modules/\n', tracked: [] });
    const { failed } = await git002(dir);
    expect(failed).toHaveLength(1);
    expect(failed[0].severity).toBe('low');
    expect(failed[0].fixable).toBe(true);
    expect(failed[0].fix).toBe('hackmyagent secure --fix');
  }, SCAN_TIMEOUT);

  it('a tracked key file present: high, fixable, fix is secure --fix, guidance as before', async () => {
    const dir = repo({ gitignore: 'node_modules/\n', tracked: ['certs/server.key'] });
    const { failed } = await git002(dir);
    expect(failed).toHaveLength(1);
    expect(failed[0].severity).toBe('high');
    expect(failed[0].fixable).toBe(true);
    expect(failed[0].fix).toBe('hackmyagent secure --fix');
    expect(failed[0].guidance).toBe(
      'These sensitive files are not git-ignored and would be committed by a single git add . (certs/server.key). '
      + 'Ignore them; if any was already committed, rotate its contents and run git rm --cached on it.',
    );
  }, SCAN_TIMEOUT);

  it('secure --fix adds the patterns and the record is fixed', async () => {
    const dir = repo({ gitignore: 'node_modules/\n', tracked: [] });
    const { result } = await git002(dir, { autoFix: true });
    const fixed = (result.allFindings ?? []).filter((f) => f.checkId === 'GIT-002' && f.fixed);
    expect(fixed).toHaveLength(1);
    expect(fixed[0].fixable).toBe(true);
    expect(git(dir, 'status', '--porcelain', '--', '.gitignore')).toBe(' M .gitignore\n');
  }, SCAN_TIMEOUT);
});
