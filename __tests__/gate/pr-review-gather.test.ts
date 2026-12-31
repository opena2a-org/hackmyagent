import { describe, it, expect, beforeAll } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as yaml from 'js-yaml';
import { tempDir } from '../helpers/temp-dir';
import { gitFreeEnv, initThrowawayRepo } from '../helpers/throwaway-repo';

/**
 * The PR review gate's `Gather review context` step, executed rather than read.
 *
 * That step decides what the review is given to read. It asks GitHub for the
 * pull request's diff, and when GitHub answers HTTP 406 (the diff is over the
 * API's size limits) it builds the same diff from the checkout. The second path
 * runs only on large pull requests, so nothing exercises it day to day.
 *
 * As `pr-review-partition.test.ts` does for the partition step, this suite
 * lifts the `run:` block out of the workflow and runs it, verbatim but for the
 * `/tmp/` prefix, against a real git repository. `gh` is a stub placed first on
 * PATH, so no row reaches the network.
 */

const WORKFLOW = path.join(__dirname, '..', '..', '.github', 'workflows', 'pr-review.yml');

const PR_NUMBER = '7';
const PR_TITLE = 'A large change';
const PR_BODY = 'Description body.';

function gatherScript(): string {
  const workflow = yaml.load(fs.readFileSync(WORKFLOW, 'utf8')) as {
    jobs: { review: { steps: Array<Record<string, unknown>> } };
  };
  const step = workflow.jobs.review.steps.find((s) => s.id === 'context');
  if (!step) throw new Error('no step with id context');
  return step.run as string;
}

/**
 * The block with its literal `/tmp/` prefix moved to this run's own directory,
 * so two runs of this suite on one machine never share a file. Refuses a block
 * whose commands spell a temporary path any other way, because the rewrite
 * would miss it.
 */
function privateCopy(script: string, tmp: string): string {
  const commands = script
    .split('\n')
    .filter((l) => !/^\s*#/.test(l))
    .join('\n');
  const fixed = (commands.match(/\/tmp\//g) ?? []).length;
  const anyTemp = (commands.match(/tmp|temp/gi) ?? []).length;
  if (fixed === 0 || anyTemp !== fixed) {
    throw new Error('the gather step names a temporary path other than the literal /tmp/');
  }
  // The block's paths are unquoted, so the replacement must be a plain word.
  if (!/^\/[A-Za-z0-9_./-]+$/.test(tmp)) throw new Error(`unusable private /tmp: ${tmp}`);
  return script.split('/tmp/').join(`${tmp}/`);
}

/**
 * What git is told on top of `gitFreeEnv()`, for the fixture and for the step:
 * no configuration of the developer's, because a global `diff.*` or attributes
 * file would change the output under test.
 */
function noUserConfig(home: string): NodeJS.ProcessEnv {
  return {
    HOME: home,
    XDG_CONFIG_HOME: home,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_ATTR_NOSYSTEM: '1',
  };
}

/**
 * `gh`, reduced to the four calls the step makes. A `pr diff` call prints the
 * file named for it when the row supplies one, and otherwise answers as GitHub
 * does for a diff over its limits: the 406 on stderr, nothing on stdout, exit
 * 1. Any call it does not know exits 64, so a step that starts asking for
 * something else fails here instead of reading an empty answer.
 */
const GH_STUB = `#!/bin/bash
printf '%s\\n' "$*" >> "$STUB_DIR/calls"
answer() {
  if [ -f "$STUB_DIR/$1" ]; then cat "$STUB_DIR/$1"; exit 0; fi
  echo "could not find pull request diff: HTTP 406: Sorry, the diff exceeded the maximum number of files (300). (https://api.github.com/repos/o/r/pulls/${PR_NUMBER})" >&2
  exit 1
}
case "$*" in
  "pr diff ${PR_NUMBER}") answer api-diff ;;
  "pr diff ${PR_NUMBER} --name-only") answer api-names ;;
  "pr view ${PR_NUMBER} --json title -q .title") echo "${PR_TITLE}" ;;
  "pr view ${PR_NUMBER} --json body -q .body") echo "${PR_BODY}" ;;
  *) echo "gh stub: unexpected call: $*" >&2; exit 64 ;;
esac
`;

type Files = Record<string, string>;

interface Fixture {
  /** Files on the base branch when the pull request was opened. */
  base: Files;
  /** Files the pull request adds or rewrites; none makes an empty change. */
  change: Files;
  /** What GitHub answers for the diff. Absent: 406. */
  apiDiff?: string;
  /** What GitHub answers for the list of names. Absent: 406. */
  apiNames?: string;
}

interface Gathered {
  status: number | null;
  stdout: string;
  stderr: string;
  /** Every `gh` call the step made, in order. */
  ghCalls: string[];
  /** A file the step left in `/tmp`. */
  read: (name: string) => string;
  /** git, in the checkout the step ran in. */
  git: (...args: string[]) => string;
}

/**
 * Lay out what `actions/checkout` leaves for a pull request (HEAD is the merge
 * of the pull request into a base branch that has moved on, and `origin/main`
 * is that base) and run the step there with the shell Actions uses.
 */
function gather(fx: Fixture): Gathered {
  const root = tempDir('hma-gather-');
  const cwd = path.join(root, 'tree');
  const tmp = path.join(root, 'tmp');
  const bin = path.join(root, 'bin');
  const stub = path.join(root, 'stub');
  const home = path.join(root, 'home');
  for (const d of [cwd, tmp, bin, stub, home]) fs.mkdirSync(d);

  const config = noUserConfig(home);
  const git = (...args: string[]): string =>
    execFileSync('git', args, {
      cwd,
      env: { ...gitFreeEnv(), ...config },
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
    });
  const commit = (files: Files, message: string): void => {
    for (const [p, content] of Object.entries(files)) {
      const fp = path.join(cwd, p);
      fs.mkdirSync(path.dirname(fp), { recursive: true });
      fs.writeFileSync(fp, content);
    }
    git('add', '-A');
    git('commit', '-q', '--allow-empty', '-m', message);
  };

  initThrowawayRepo(cwd);
  git('symbolic-ref', 'HEAD', 'refs/heads/main');
  commit(fx.base, 'base');
  git('checkout', '-q', '-b', 'change');
  commit(fx.change, 'change');
  git('checkout', '-q', 'main');
  commit({ 'landed-on-main.txt': 'landed after the pull request was opened\n' }, 'main moves on');
  git('update-ref', 'refs/remotes/origin/main', 'main');
  git('checkout', '-q', '--detach');
  git('merge', '-q', '--no-ff', '-m', 'merge', 'change');

  fs.writeFileSync(path.join(bin, 'gh'), GH_STUB, { mode: 0o755 });
  if (fx.apiDiff !== undefined) fs.writeFileSync(path.join(stub, 'api-diff'), fx.apiDiff);
  if (fx.apiNames !== undefined) fs.writeFileSync(path.join(stub, 'api-names'), fx.apiNames);

  const scriptPath = path.join(root, 'step.sh');
  fs.writeFileSync(scriptPath, privateCopy(gatherScript(), tmp));
  // `bash -e` is what Actions runs a step with when it names no shell.
  const r = spawnSync('bash', ['-e', scriptPath], {
    cwd,
    env: {
      ...gitFreeEnv(),
      ...config,
      PATH: `${bin}${path.delimiter}${process.env.PATH ?? ''}`,
      STUB_DIR: stub,
      GH_TOKEN: 'stub',
      PR_NUMBER,
      BASE_REF: 'main',
    },
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  if (r.error) throw r.error;

  const calls = path.join(stub, 'calls');
  return {
    status: r.status,
    stdout: r.stdout,
    stderr: r.stderr,
    ghCalls: fs.existsSync(calls) ? fs.readFileSync(calls, 'utf8').trimEnd().split('\n') : [],
    read: (name) => fs.readFileSync(path.join(tmp, name), 'utf8'),
    git,
  };
}

/** The diff source the step wrote to the run log, one entry per such line. */
function recordedSource(r: Gathered): string[] {
  return r.stdout
    .split('\n')
    .filter((l) => l.startsWith('diff source: '))
    .map((l) => l.slice('diff source: '.length));
}

/** The paths of a diff's `diff --git` headers, in order. */
function headers(diff: string): string[] {
  return [...diff.matchAll(/^diff --git a\/(\S+) b\/\1$/gm)].map((m) => m[1]);
}

const SMALL: Fixture = {
  base: { 'src/a.ts': 'export const a = 1;\n' },
  change: { 'src/a.ts': 'export const a = 2;\n' },
};

describe('PR review gate: gather review context', () => {
  it('carries no workflow expression, so the block that runs here is the one that runs there', () => {
    expect(gatherScript()).not.toContain('${{');
  });

  describe('the recorded diff source', () => {
    it('is api when GitHub answers, and the diff is the one GitHub sent', () => {
      const apiDiff = 'diff --git a/src/a.ts b/src/a.ts\n+// as GitHub sent it\n';
      const r = gather({ ...SMALL, apiDiff, apiNames: 'src/a.ts\n' });
      expect(r.status, r.stderr).toBe(0);
      expect(recordedSource(r)).toEqual(['api']);
      expect(r.read('pr_diff.txt')).toBe(apiDiff);
      expect(r.read('pr_changed_files.txt')).toBe('src/a.ts\n');
    });

    it('names the local diff and the local file list when GitHub answers 406 to both', () => {
      const r = gather(SMALL);
      expect(r.status, r.stderr).toBe(0);
      expect(r.stderr).toContain('HTTP 406');
      expect(r.ghCalls.slice(0, 2)).toEqual([`pr diff ${PR_NUMBER}`, `pr diff ${PR_NUMBER} --name-only`]);
      expect(recordedSource(r)).toEqual(['local-git,local-git-names']);
      expect(headers(r.read('pr_diff.txt'))).toEqual(['src/a.ts']);
      expect(r.read('pr_diff.txt')).toContain('\n-export const a = 1;\n+export const a = 2;\n');
      expect(r.read('pr_changed_files.txt')).toBe('src/a.ts\n');
      expect(r.read('pr_title.txt')).toBe(`${PR_TITLE}\n`);
      expect(r.read('pr_body.txt')).toBe(`${PR_BODY}\n`);
    });

    it('names only the half that was built locally when GitHub answers the other', () => {
      const names = gather({ ...SMALL, apiDiff: 'diff --git a/src/a.ts b/src/a.ts\n' });
      expect(names.status, names.stderr).toBe(0);
      expect(recordedSource(names)).toEqual(['api,local-git-names']);

      const diff = gather({ ...SMALL, apiNames: 'src/a.ts\n' });
      expect(diff.status, diff.stderr).toBe(0);
      expect(recordedSource(diff)).toEqual(['local-git']);
    });
  });

  it('builds the whole diff of a 301-file pull request, one past the API limit', () => {
    const paths = Array.from({ length: 301 }, (_, i) => `src/f${String(i).padStart(3, '0')}.ts`);
    const change: Files = {};
    for (const p of paths) change[p] = `export const from = '${p}';\n`;
    const r = gather({ base: { 'README.md': 'base\n' }, change });

    expect(r.status, r.stderr).toBe(0);
    expect(recordedSource(r)).toEqual(['local-git,local-git-names']);
    const diff = r.read('pr_diff.txt');
    // Exactly the pull request's files: what landed on main since is not its.
    expect(headers(diff)).toEqual(paths);
    expect([...diff.matchAll(/^\+export const from = '(.+)';$/gm)].map((m) => m[1])).toEqual(paths);
    expect(r.read('pr_changed_files.txt')).toBe(paths.map((p) => `${p}\n`).join(''));
    expect(r.read('pr_file_count.txt')).toBe('301\n');
    expect(r.read('pr_diff_size.txt')).toBe(`${Buffer.byteLength(diff)}\n`);
  });

  // The two `it.fails` rows below state what the step must do once its local
  // diff is hardened. vitest reports an `it.fails` row as a failure as soon as
  // its assertion holds, so the change that hardens the step turns them red
  // here, and changes each `it.fails` to `it`.
  //
  // `it.fails` accepts any error, so each row holds one assertion and nothing
  // else. The step runs in `beforeAll`, and an ordinary row checks the fixture:
  // a broken fixture fails the suite and is not taken for the expected failure.

  describe('a pull request that sets the -diff attribute on a file it changes', () => {
    const ADDED = '+export const scan = 2;';
    let r: Gathered;
    beforeAll(() => {
      r = gather({
        base: { 'src/scan.ts': 'export const scan = 1;\n' },
        change: { '.gitattributes': 'src/scan.ts -diff\n', 'src/scan.ts': 'export const scan = 2;\n' },
      });
    });

    it('takes the local diff, which covers both files', () => {
      expect(r.status, r.stderr).toBe(0);
      expect(recordedSource(r)).toEqual(['local-git,local-git-names']);
      expect(r.read('pr_changed_files.txt')).toBe('.gitattributes\nsrc/scan.ts\n');
      expect(headers(r.read('pr_diff.txt'))).toEqual(['.gitattributes', 'src/scan.ts']);
      // The line the next row looks for is really part of this change.
      expect(r.git('diff', '--text', 'origin/main...HEAD').split('\n')).toContain(ADDED);
    });

    it.fails('cannot blank the changed file in the diff', () => {
      expect(r.read('pr_diff.txt').split('\n')).toContain(ADDED);
    });
  });

  describe('a local diff that comes out empty', () => {
    let r: Gathered;
    beforeAll(() => {
      r = gather({ base: { 'src/a.ts': 'export const a = 1;\n' }, change: {} });
    });

    it('is what the step got after GitHub answered 406', () => {
      expect(r.ghCalls[0]).toBe(`pr diff ${PR_NUMBER}`);
      expect(r.stderr).toContain('HTTP 406');
      expect(r.git('diff', '--text', 'origin/main...HEAD')).toBe('');
      expect(r.read('pr_diff.txt')).toBe('');
    });

    it.fails('fails the step', () => {
      expect(r.status).not.toBe(0);
    });
  });
});
