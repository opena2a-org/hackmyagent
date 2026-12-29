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
 * With no pattern missing the record is now `fixable: false`. For a file git
 * tracks its `fix` is `git --literal-pathspecs rm --cached -- <file>`, which
 * untracks that file and no other; for a file git does not track it names a
 * `.gitignore` rule instead. Its guidance names the same for each file, and
 * the `.hmaignore` line `<file>:GIT-002 # <reason>` for a file meant to be
 * committed (the format refuses a `<path>:<CHECK-ID>` rule with no reason).
 * With a pattern missing the record is as before.
 */
import { describe, it, expect } from 'vitest';
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { citationPath, gitUntrackCommand } from '../../src/ui/shell-quote';
import { tempDir } from '../helpers/temp-dir';
import { gitFreeEnv, initThrowawayRepo } from '../helpers/throwaway-repo';

const COMPLETE_GITIGNORE = '.env\nsecrets.json\n*.pem\n*.key\n';
const SCAN_TIMEOUT = 60_000;
const SRC = path.resolve(__dirname, '../../src');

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
  // Byte for byte: a fixture name holding `*` or a leading `:` is that one file.
  git(dir, '--literal-pathspecs', 'add', '-f', '--', '.gitignore', 'package.json', ...opts.tracked);
  expect(git(dir, 'ls-files', '-z').split('\0').filter(Boolean).sort())
    .toEqual(['.gitignore', 'package.json', ...opts.tracked].sort());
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
    expect(failed[0].fix).toBe('git --literal-pathspecs rm --cached -- certs/server.key');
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
    expect(failed[0].guidance).toContain('git --literal-pathspecs rm --cached -- certs/server.key');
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
      expect(failed[0].guidance).toContain(`git --literal-pathspecs rm --cached -- ${file}`);
      expect(failed[0].guidance).toContain(`${file}:GIT-002 # <reason>`);
      expect(failed[0].fix).toContain(`git --literal-pathspecs rm --cached -- ${file}`);
    }
    expect(failed[0].fix).not.toContain('secure --fix');
    paste(dir, failed[0].fix as string);
    expect((await git002(dir)).failed).toEqual([]);
  }, SCAN_TIMEOUT);

  it('quotes a name with a space in the command, and the command untracks that file', async () => {
    const dir = repo({ gitignore: COMPLETE_GITIGNORE, tracked: ['old keys/server.key'] });
    const { failed } = await git002(dir);
    expect(failed).toHaveLength(1);
    expect(failed[0].fix).toBe("git --literal-pathspecs rm --cached -- 'old keys/server.key'");
    expect(failed[0].guidance).toContain("git --literal-pathspecs rm --cached -- 'old keys/server.key'");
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
    expect(failed[0].fix).toBe("git --literal-pathspecs rm --cached -- 'certs/a*.key'");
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
    expect(failed[0].guidance).not.toContain(`rm --cached -- ${hidden}`);
  }, SCAN_TIMEOUT);
});

describe('GIT-002 with no pattern missing: a file a .gitignore rule re-includes', () => {
  it('is not fixable and names the .gitignore remedy, with no git command, in a tree that is not a git repository', async () => {
    const dir = tempDir('hma-git002-reincluded-');
    writeFileSync(path.join(dir, 'package.json'), '{"name":"p","version":"1.0.0"}\n');
    writeFileSync(path.join(dir, '.gitignore'), `${COMPLETE_GITIGNORE}!certs/server.key\n`);
    mkdirSync(path.join(dir, 'certs'));
    writeFileSync(path.join(dir, 'certs', 'server.key'), 'not a real key\n');
    const { failed } = await git002(dir);
    expect(failed).toHaveLength(1);
    expect(failed[0].severity).toBe('high');
    expect(failed[0].fixable).toBe(false);
    expect(failed[0].fix).toBe(
      'Git tracks none of the files listed on this finding. For each, add a rule for it to .gitignore, '
      + 'or remove the .gitignore rule that re-includes it.',
    );
    expect(failed[0].fix).not.toContain('secure --fix');
    expect(failed[0].guidance).not.toContain('rm --cached');
    expect(failed[0].guidance).toContain('Git does not track certs/server.key');
    expect(failed[0].guidance).toContain('remove the .gitignore rule that re-includes it');
    expect(failed[0].guidance).toContain('certs/server.key:GIT-002 # <reason>');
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

/**
 * A file name is data to git as well as to the shell. git reads `*`, `?`, `[`
 * and a leading `:` in a path argument as a pattern, whatever the shell
 * quoting, so the command names its file with pathspec matching switched off.
 */
describe('GIT-002 with no pattern missing: the command for one file untracks that file only', () => {
  const PAIRS: Array<[named: string, bystander: string]> = [
    ['certs/a*.key', 'certs/ab.key'],
    ['*.key', 'other.key'],
    ['certs/a?.key', 'certs/ab.key'],
    ['certs/[ab].key', 'certs/a.key'],
    ['certs/a\\*.key', 'certs/a*.key'],
    [':x.key', 'x.key'],
  ];
  for (const [named, bystander] of PAIRS) {
    it(`the command for ${named} leaves ${bystander} tracked`, async () => {
      const dir = repo({ gitignore: COMPLETE_GITIGNORE, tracked: [named, bystander] });
      const { failed } = await git002(dir);
      expect(failed).toHaveLength(1);
      expect([...(failed[0].details?.files as string[])].sort()).toEqual([named, bystander].sort());
      const cited = citationPath(named) as string;
      const commands = (failed[0].fix as string).split(' && ').filter((c) => c.endsWith(` ${cited}`));
      expect(commands).toHaveLength(1);
      paste(dir, commands[0]);
      const left = git(dir, 'ls-files', '-z').split('\0');
      expect(left).not.toContain(named);
      expect(left).toContain(bystander);
    }, SCAN_TIMEOUT);
  }

  it('the whole fix for a file named *.key leaves a tracked key the finding does not name', async () => {
    // `deploy/ca.key` is set aside by the person's own .hmaignore line, so the
    // finding names `*.key` alone and its fix must not reach the other file.
    const dir = repo({ gitignore: COMPLETE_GITIGNORE, tracked: ['*.key', 'deploy/ca.key'] });
    writeFileSync(path.join(dir, '.hmaignore'), 'deploy/ca.key:GIT-002 # the test certificate\n');
    const { failed, outOfScope } = await git002(dir);
    expect(failed).toHaveLength(1);
    expect(failed[0].details?.files).toEqual(['*.key']);
    expect(outOfScope).toHaveLength(1);
    paste(dir, failed[0].fix as string);
    expect(git(dir, 'ls-files', '-z').split('\0').filter((f) => f.endsWith('.key'))).toEqual(['deploy/ca.key']);
  }, SCAN_TIMEOUT);
});

describe('GIT-002 with no pattern missing: a file git does not track gets no git rm --cached', () => {
  it('a re-included untracked file beside a tracked one: the fix untracks the tracked file', async () => {
    const dir = repo({
      gitignore: `${COMPLETE_GITIGNORE}!certs/local.key\n`,
      tracked: ['certs/server.key'],
    });
    writeFileSync(path.join(dir, 'certs', 'local.key'), 'not a real key\n');
    const { failed } = await git002(dir);
    expect(failed).toHaveLength(1);
    expect([...(failed[0].details?.files as string[])].sort()).toEqual(['certs/local.key', 'certs/server.key']);
    expect(failed[0].fixable).toBe(false);
    expect(failed[0].fix).toContain('rm --cached -- certs/server.key');
    expect(failed[0].fix).not.toContain('rm --cached -- certs/local.key');
    expect(failed[0].guidance).not.toContain('rm --cached -- certs/local.key');
    // The guidance says what to do for the file git does not track.
    expect(failed[0].guidance).toContain('Git does not track certs/local.key');
    expect(failed[0].guidance).toContain('certs/local.key:GIT-002 # <reason>');
    // The command part of the fix runs to its end and untracks the tracked file.
    const command = (failed[0].fix as string).slice((failed[0].fix as string).indexOf('git --literal-pathspecs'));
    paste(dir, command);
    expect(git(dir, 'ls-files', '--', 'certs/server.key')).toBe('');
    const after = await git002(dir);
    expect(after.failed).toHaveLength(1);
    expect(after.failed[0].details?.files).toEqual(['certs/local.key']);
    expect(after.failed[0].fix).not.toContain('rm --cached');
  }, SCAN_TIMEOUT);

  it('an untracked credentials.json no rule covers: no git rm --cached, and the .gitignore remedy', async () => {
    const dir = repo({ gitignore: COMPLETE_GITIGNORE, tracked: [] });
    writeFileSync(path.join(dir, 'credentials.json'), '{"note":"not a real credential"}\n');
    const { failed } = await git002(dir);
    expect(failed).toHaveLength(1);
    expect(failed[0].severity).toBe('high');
    expect(failed[0].details?.files).toEqual(['credentials.json']);
    expect(failed[0].fixable).toBe(false);
    expect(failed[0].fix).not.toContain('rm --cached');
    expect(failed[0].fix).not.toContain('secure --fix');
    expect(failed[0].fix).toContain('.gitignore');
    expect(failed[0].guidance).not.toContain('rm --cached');
    expect(failed[0].guidance).toContain('Git does not track credentials.json');
    expect(failed[0].guidance).toContain('credentials.json:GIT-002 # <reason>');
  }, SCAN_TIMEOUT);
});

describe('GIT-002 with no pattern missing: git cannot be run', () => {
  it('names no command that depends on what git tracks, and gives both remedies in a sentence', async () => {
    const dir = repo({ gitignore: `${COMPLETE_GITIGNORE}!certs/server.key\n`, tracked: ['certs/server.key'] });
    const savedPath = process.env.PATH;
    // A PATH that holds no git, for this scan only.
    process.env.PATH = tempDir('hma-git002-no-git-');
    let failed;
    try {
      ({ failed } = await git002(dir));
    } finally {
      process.env.PATH = savedPath;
    }
    expect(failed).toHaveLength(1);
    expect(failed[0].severity).toBe('high');
    expect(failed[0].details?.files).toEqual(['certs/server.key']);
    expect(failed[0].fixable).toBe(false);
    expect(failed[0].fix).not.toContain('secure --fix');
    expect(failed[0].fix).not.toContain('rm --cached -- ');
    expect(failed[0].fix).toContain('Git gave no list of the files it tracks here');
    expect(failed[0].fix).toContain('git rm --cached');
    expect(failed[0].fix).toContain('.gitignore');
    expect(failed[0].guidance).toContain('certs/server.key:GIT-002 # <reason>');
  }, SCAN_TIMEOUT);
});

describe('the command that stops git tracking a file is built in one place', () => {
  it('gitUntrackCommand switches pathspec matching off and ends the options', () => {
    expect(gitUntrackCommand('certs/server.key')).toBe('git --literal-pathspecs rm --cached -- certs/server.key');
    expect(gitUntrackCommand('certs/a*.key')).toBe("git --literal-pathspecs rm --cached -- 'certs/a*.key'");
    expect(gitUntrackCommand('-r.key')).toBe('git --literal-pathspecs rm --cached -- ./-r.key');
    expect(gitUntrackCommand('certs/a\u202Eb.key')).toBeUndefined();
  });

  it('a file whose name starts with a dash is untracked by its command', () => {
    const dir = repo({ gitignore: COMPLETE_GITIGNORE, tracked: ['-r.key', 'r.key'] });
    paste(dir, gitUntrackCommand('-r.key') as string);
    expect(git(dir, 'ls-files', '-z').split('\0').filter((f) => f.endsWith('.key'))).toEqual(['r.key']);
  });

  it('no source file builds git rm --cached on a name by itself', () => {
    const offenders: string[] = [];
    const walk = (d: string): void => {
      for (const e of readdirSync(d, { withFileTypes: true })) {
        const p = path.join(d, e.name);
        if (e.isDirectory()) walk(p);
        else if (/\.(ts|tsx|mts|cts|js|mjs|cjs)$/.test(e.name)) {
          readFileSync(p, 'utf8').split('\n').forEach((line, i) => {
            if (/rm\s+--cached[^\n]*\$\{/.test(line)) offenders.push(`${path.relative(SRC, p)}:${i + 1}`);
          });
        }
      }
    };
    walk(SRC);
    expect(offenders.map((o) => o.replace(/:\d+$/, ''))).toEqual([path.join('ui', 'shell-quote.ts')]);
  });
});
