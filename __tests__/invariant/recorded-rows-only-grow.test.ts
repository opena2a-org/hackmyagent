/**
 * A change under `src/` may add to the recorded findings and takes nothing
 * from them, from the tests that hold them or from the pinned tests.
 *
 * The first block judges this working tree against its base. The rest runs
 * the same `judge` on planted changes in a throwaway repository.
 */
import { describe, it, expect, beforeEach } from 'vitest';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { GUARD_FILES, findBase, judge, readChange } from '../helpers/invariant-guard';
import { serialize, type RecordedHost, type Row } from '../helpers/invariant-surfaces';
import { tempDir } from '../helpers/temp-dir';
import { gitFreeEnv, initThrowawayRepo } from '../helpers/throwaway-repo';

const ROOT = path.resolve(__dirname, '../..');
const BASE = findBase(ROOT);

describe('this change', () => {
  // Red when a commit changes any line under src/ and, with it, takes a row
  // from a recorded file, edits one of GUARD_FILES or loses a pinned line.
  it.skipIf(BASE === null)('takes nothing from what is recorded (skipped when git holds no base to compare with)', () => {
    const { base, now, changedPaths } = readChange(ROOT, BASE!);
    expect(judge(base, now, changedPaths)).toEqual([]);
  });
});

// ── Planted changes ────────────────────────────────────────────────────────
const RECORDED = '__tests__/fixtures/invariant/recorded/host.json';
const PINNED = '__tests__/cli/deep/some-findings-pinned.test.ts';
const PINS = '__tests__/advisory-pins.test.ts';
const SOURCE = 'src/check.ts';

const row = (over: Partial<Row> = {}): Row => ({
  checkId: 'ONE-001', file: 'a.js', line: 3, severity: 'high', guidance: true, fix: true, text: 'block', ...over,
});
const HOST: RecordedHost = {
  score: 60,
  exit: 1,
  rows: [row(), row({ checkId: 'TWO-001', line: null, severity: 'medium', text: 'folded' })],
};
const recorded = (over: Partial<RecordedHost> = {}): string => serialize({ ...HOST, ...over });

describe('judge, on planted changes', { timeout: 300_000 }, () => {
  let repo: string;

  const git = (...args: string[]): string =>
    execFileSync('git', ['-C', repo, '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', ...args], {
      env: gitFreeEnv(), encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
  const put = (file: string, text: string): void => {
    fs.mkdirSync(path.dirname(path.join(repo, file)), { recursive: true });
    fs.writeFileSync(path.join(repo, file), text);
  };
  const commitAll = (message: string): string => {
    git('add', '-A');
    git('commit', '-q', '-m', message);
    return git('rev-parse', 'HEAD');
  };
  /** What is refused about the uncommitted changes. */
  const refused = (): string[] => {
    const { base, now, changedPaths } = readChange(repo, findBase(repo, 'HEAD')!);
    return judge(base, now, changedPaths);
  };
  const changeSource = (): void => put(SOURCE, 'export const n = 2;\n');

  beforeEach(() => {
    repo = tempDir('hma-invariant-guard-');
    initThrowawayRepo(repo);
    put(SOURCE, 'export const n = 1;\n');
    put(RECORDED, recorded());
    put(PINNED, 'first\nsecond\nthird\n');
    put(PINS, 'first\nsecond\n');
    for (const file of GUARD_FILES) put(file, '// as it was\n');
    commitAll('base');
  });

  // Each case below turns red when the named line of `judge`
  // (__tests__/helpers/invariant-guard.ts) is dropped.

  // `for (const { kind, what } of losses(recorded, current))`
  it.each<[string, Partial<RecordedHost>]>([
    ['a row removed', { rows: [HOST.rows[0]] }],
    ['a severity lowered', { rows: [row({ severity: 'medium' }), HOST.rows[1]] }],
    ['a row shown less', { rows: [HOST.rows[0], { ...HOST.rows[1], text: 'tail' }] }],
    ['a line dropped from a row', { rows: [row({ line: null }), HOST.rows[1]] }],
    ['a fix dropped from a row', { rows: [row({ fix: false }), HOST.rows[1]] }],
    ['a score raised', { score: 61 }],
    ['an exit of 1 turned to 0', { exit: 0 }],
  ])('with a src/ change, %s is refused; without one it is allowed', (_what, over) => {
    put(RECORDED, recorded(over));
    expect(refused()).toEqual([]);
    changeSource();
    expect(refused()).toHaveLength(1);
    expect(refused()[0]).toContain(`${RECORDED} records less`);
  });

  // `if (!current) refused.push(...)`
  it('with a src/ change, a recorded file removed is refused', () => {
    fs.rmSync(path.join(repo, RECORDED));
    expect(refused()).toEqual([]);
    changeSource();
    expect(refused()).toEqual([`${RECORDED} is gone`]);
  });

  // `losses` (invariant-surfaces.ts) compared by equality would refuse these.
  it('with a src/ change, a row added, a severity raised and a score lowered are allowed', () => {
    changeSource();
    put(RECORDED, recorded({
      score: 50,
      rows: [row({ severity: 'critical' }), { ...HOST.rows[1], line: 9, text: 'block' }, row({ checkId: 'NEW-001' })],
    }));
    put('__tests__/fixtures/invariant/recorded/new-host.json', recorded());
    expect(refused()).toEqual([]);
  });

  // `unmatched` (invariant-surfaces.ts): each row needs a partner of its own.
  it('with a src/ change, one of two equal rows removed is refused', () => {
    put(RECORDED, recorded({ rows: [row(), row()] }));
    commitAll('two equal rows');
    changeSource();
    put(RECORDED, recorded({ rows: [row(), row({ line: 4 })] }));
    expect(refused()).toHaveLength(1);
  });

  // `if (changedPaths.includes(file))`
  it.each(GUARD_FILES)('with a src/ change, an edit of %s is refused; without one it is allowed', (file) => {
    put(file, '// as it was\n// and more\n');
    expect(refused()).toEqual([]);
    changeSource();
    expect(refused()).toEqual([`${file} changes together with src/`]);
  });

  // `lostLine(text, current)`
  it.each([PINNED, PINS])('with a src/ change, a line lost from %s is refused, a line added is allowed', (file) => {
    const text = fs.readFileSync(path.join(repo, file), 'utf8');
    changeSource();
    put(file, text.replace('second\n', 'second\nadded\n'));
    expect(refused()).toEqual([]);
    put(file, text.replace('second\n', ''));
    expect(refused()).toEqual([`${file} loses a line: second`]);
    fs.rmSync(path.join(repo, file));
    expect(refused()).toEqual([`${file} loses a line: first`]);
    git('checkout', '-q', '--', SOURCE);
    expect(refused()).toEqual([]);
  });

  // `...nulSeparated(git(root, 'ls-files', '--others', ...))` in `readChange`
  it('a new, uncommitted file under src/ is a src/ change; a path that only contains src/ is not', () => {
    put(RECORDED, recorded({ score: 61 }));
    put('test/src/new.ts', '');
    expect(refused()).toEqual([]);
    put('src/new.ts', '');
    expect(refused()).toHaveLength(1);
  });

  describe('the base', () => {
    // `if (shared !== null && shared !== head) return shared` and
    // `return commit(root, 'HEAD~1')` in `findBase`
    it('is the merge base with origin/main, or the commit before HEAD when that is HEAD', () => {
      const first = git('rev-parse', 'HEAD');
      changeSource();
      const second = commitAll('second');
      expect(findBase(repo, '')).toBe(first);
      put(SOURCE, 'export const n = 3;\n');
      const third = commitAll('third');
      git('update-ref', 'refs/remotes/origin/main', first);
      expect(findBase(repo, '')).toBe(first);
      git('update-ref', 'refs/remotes/origin/main', third);
      expect(findBase(repo, '')).toBe(second);
    });

    // `if (commit(root, 'HEAD^2') !== null) return commit(root, 'HEAD^1')`
    it('is the first parent of a merge', () => {
      const root = git('rev-parse', 'HEAD');
      changeSource();
      const mine = commitAll('mine');
      git('checkout', '-q', '-b', 'side', root);
      put('README.md', 'side\n');
      commitAll('side');
      git('checkout', '-q', '--detach', mine);
      git('merge', '-q', '--no-ff', '-m', 'merge', 'side');
      git('update-ref', 'refs/remotes/origin/main', root);
      expect(findBase(repo, '')).toBe(mine);
    });

    // `if (named)` and the error below it
    it('is the commit HMA_INVARIANT_BASE names, and a name git does not know is an error', () => {
      const first = git('rev-parse', 'HEAD');
      changeSource();
      commitAll('second');
      git('commit', '-q', '--allow-empty', '-m', 'third');
      expect(findBase(repo, first)).toBe(first);
      expect(() => findBase(repo, 'no-such-ref')).toThrow('HMA_INVARIANT_BASE names no commit here');
    });

    // `return commit(root, 'HEAD~1')`: null here is what `it.skipIf` reads.
    it('is null, and the test of this change is skipped, when git holds none', () => {
      expect(findBase(repo, '')).toBeNull();
      expect(findBase(tempDir('hma-invariant-no-git-'), '')).toBeNull();
    });
  });
});
