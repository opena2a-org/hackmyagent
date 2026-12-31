/**
 * What a change under `src/` may do to the recorded findings, to the tests
 * that hold them and to the pinned tests: add to them, and nothing else.
 *
 * `readChange` reads two sides from git, the base and the working tree, so
 * uncommitted changes count. `judge` is pure and says what it refuses. A
 * change with no path under `src/` is refused nothing: that is how the
 * recorded files are written again.
 */
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { losses, type RecordedHost } from './invariant-surfaces';
import { gitFreeEnv } from './throwaway-repo';

const RECORDED = /^__tests__\/fixtures\/invariant\/recorded\/[^/]+\.json$/;
const PINNED = /^__tests__\/(?:.*\/)?[^/]*(?:pinned|pins)[^/]*\.test\.ts$/;

/** The files that decide what is held. */
export const GUARD_FILES: readonly string[] = [
  '__tests__/helpers/invariant-hosts.ts',
  '__tests__/helpers/invariant-surfaces.ts',
  '__tests__/helpers/invariant-guard.ts',
  '__tests__/invariant/recorded-findings-stay.test.ts',
  '__tests__/invariant/hosts-sit-at-their-limits.test.ts',
  '__tests__/invariant/recorded-rows-only-grow.test.ts',
];

/** One side of a change, each file by its path from the root of the repository. */
export interface Side {
  recorded: Readonly<Record<string, RecordedHost>>;
  pinned: Readonly<Record<string, string>>;
}

export interface Change { base: Side; now: Side; changedPaths: string[] }

/** The first line of `before` that is not in `after`, in order; undefined when none is lost. */
function lostLine(before: string, after: string): string | undefined {
  const lines = after.split('\n');
  let next = 0;
  return before.split('\n').find((line) => {
    const found = lines.indexOf(line, next);
    if (found < 0) return true;
    next = found + 1;
    return false;
  });
}

/** What is refused, one sentence each. Empty when the change may stand. */
export function judge(base: Side, now: Side, changedPaths: readonly string[]): string[] {
  if (!changedPaths.some((p) => p.startsWith('src/'))) return [];
  const refused: string[] = [];
  for (const [file, recorded] of Object.entries(base.recorded)) {
    const current = now.recorded[file];
    if (!current) refused.push(`${file} is gone`);
    else for (const { kind, what } of losses(recorded, current)) refused.push(`${file} records less (${kind}): ${what}`);
  }
  for (const file of GUARD_FILES) {
    if (changedPaths.includes(file)) refused.push(`${file} changes together with src/`);
  }
  for (const [file, text] of Object.entries(base.pinned)) {
    const current = now.pinned[file];
    const lost = current === undefined ? text.split('\n')[0] : lostLine(text, current);
    if (lost !== undefined) refused.push(`${file} loses a line: ${lost.trim()}`);
  }
  return refused;
}

// ── Reading git ────────────────────────────────────────────────────────────
function git(root: string, ...args: string[]): string {
  return execFileSync('git', ['-C', root, ...args], {
    env: gitFreeEnv(), encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 64 * 1024 * 1024,
  });
}

/** The full id of the commit `ref` names, or null when it names none. */
function commit(root: string, ref: string): string | null {
  try {
    return git(root, 'rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`).trim();
  } catch {
    return null;
  }
}

function mergeBase(root: string, a: string, b: string): string | null {
  try {
    return git(root, 'merge-base', a, b).trim();
  } catch {
    return null;
  }
}

/**
 * The commit the working tree is compared with: `HMA_INVARIANT_BASE` when set,
 * else the first parent of a merge, else the merge base with origin/main when
 * it is not HEAD itself, else the commit before HEAD. Null when git has none.
 */
export function findBase(root: string, named: string | undefined = process.env.HMA_INVARIANT_BASE): string | null {
  if (named) {
    const base = commit(root, named);
    // A base somebody asked for and did not get is an error, not a skip.
    if (base === null) throw new Error(`HMA_INVARIANT_BASE names no commit here: ${named}`);
    return base;
  }
  const head = commit(root, 'HEAD');
  if (head === null) return null;
  if (commit(root, 'HEAD^2') !== null) return commit(root, 'HEAD^1');
  const main = commit(root, 'refs/remotes/origin/main');
  const shared = main === null ? null : mergeBase(root, head, main);
  if (shared !== null && shared !== head) return shared;
  return commit(root, 'HEAD~1');
}

const nulSeparated = (out: string): string[] => out.split('\0').filter((p) => p !== '');

function side(files: readonly string[], read: (file: string) => string | undefined): Side {
  const recorded: Record<string, RecordedHost> = {};
  const pinned: Record<string, string> = {};
  for (const file of files) {
    const text = read(file);
    if (text === undefined) continue;
    if (RECORDED.test(file)) recorded[file] = JSON.parse(text) as RecordedHost;
    else pinned[file] = text;
  }
  return { recorded, pinned };
}

/** Both sides of the change from `base` to the working tree of `root`. */
export function readChange(root: string, base: string): Change {
  const held = nulSeparated(git(root, 'ls-tree', '-r', '-z', '--name-only', '--full-tree', base, '--', '__tests__'))
    .filter((file) => RECORDED.test(file) || PINNED.test(file));
  return {
    base: side(held, (file) => git(root, 'show', `${base}:${file}`)),
    now: side(held, (file) => {
      const full = path.join(root, file);
      return fs.existsSync(full) ? fs.readFileSync(full, 'utf8') : undefined;
    }),
    changedPaths: [...new Set([
      ...nulSeparated(git(root, 'diff', '--name-only', '--no-renames', '-z', base)),
      ...nulSeparated(git(root, 'ls-files', '--others', '--exclude-standard', '-z')),
    ])],
  };
}
