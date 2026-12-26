/**
 * The release of this repository's pending changelog entries, cut in a scratch
 * directory: a dry run that writes nothing in the repository.
 *
 * `scripts/changelog.mjs release` moves the fragments of `changelog.d/` into
 * part files under `changelog/<version>/` and links them from CHANGELOG.md.
 * A test that asks what the repository holds after the next release (how large
 * the files are, what a scan of them reports) copies the changelog here and
 * runs the release on the copy.
 */
import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { gitFreeEnv } from './throwaway-repo';

const REPO_ROOT = path.join(__dirname, '..', '..');
const SCRIPT = path.join(REPO_ROOT, 'scripts', 'changelog.mjs');

/** The date every scratch release carries, so that two runs write the same bytes. */
export const SCRATCH_RELEASE_DATE = '2026-03-01';

/**
 * Copies CHANGELOG.md, `changelog.d/` and, when a release has written it,
 * `changelog/` from the repository into `dir`. Returns the names of the
 * pending fragments, sorted.
 */
export function copyChangelog(dir: string): string[] {
  cpSync(path.join(REPO_ROOT, 'CHANGELOG.md'), path.join(dir, 'CHANGELOG.md'));
  cpSync(path.join(REPO_ROOT, 'changelog.d'), path.join(dir, 'changelog.d'), { recursive: true });
  const parts = path.join(REPO_ROOT, 'changelog');
  if (existsSync(parts)) cpSync(parts, path.join(dir, 'changelog'), { recursive: true });
  return readdirSync(path.join(dir, 'changelog.d')).filter((n) => n !== 'README.md').sort();
}

/**
 * The version the scratch release takes: the next minor below 1.0.0 and the
 * next major from 1.0.0 on, which is the rise every pending entry admits,
 * a breaking one included.
 */
export function nextReleaseVersion(changelog: string): string {
  const newest = /^## \[(\d+)\.(\d+)\.\d+\] - \d{4}-\d{2}-\d{2}$/m.exec(changelog);
  if (newest === null) throw new Error('CHANGELOG.md has no dated release heading (## [X.Y.Z] - YYYY-MM-DD)');
  return newest[1] === '0' ? `0.${Number(newest[2]) + 1}.0` : `${Number(newest[1]) + 1}.0.0`;
}

/**
 * Runs `release` on the copy in `dir` and returns the version it cut and what
 * the command printed. A release the script refuses throws with its message.
 */
export function releasePending(dir: string): { version: string; stdout: string } {
  const version = nextReleaseVersion(readFileSync(path.join(dir, 'CHANGELOG.md'), 'utf8'));
  const r = spawnSync(process.execPath, [SCRIPT, 'release', '--version', version, '--date', SCRATCH_RELEASE_DATE], {
    cwd: dir,
    env: gitFreeEnv(),
    encoding: 'utf8',
  });
  if (r.status !== 0) throw new Error(`release ${version} in ${dir} exited ${r.status}: ${r.stderr}`);
  return { version, stdout: r.stdout };
}
