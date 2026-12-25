/**
 * Which versions a pinned recording may name.
 *
 * A recording is rendered from a published build, and the version a release
 * commit writes into package.json is not published until after that commit.
 * So a recording may show the version in package.json or the release before
 * it, and nothing older: a release can keep the recording of the release
 * before it, and the release after that fails until the recording is rendered
 * again.
 *
 * `current` is the version in package.json. `previous` is the highest dated
 * release heading of CHANGELOG.md (`## [X.Y.Z] - YYYY-MM-DD`) whose version is
 * lower than `current`. A version is admitted when
 * `previous <= version <= current`, compared number by number, so 0.9.0 is
 * lower than 0.10.0.
 */
import { readFileSync } from 'node:fs';
import * as path from 'node:path';

const REPO_ROOT = path.join(__dirname, '..', '..');

type Triple = [number, number, number];

export interface RecordedRelease {
  /** The version in package.json. */
  current: string;
  /** The highest dated release heading of CHANGELOG.md below `current`. */
  previous: string;
  /** The admitted range in words, for a failure message. */
  range: string;
  /** Whether a recording may name `version`. Throws, naming `file`, when `version` is not three numbers. */
  admits(version: string, file: string): boolean;
}

/** The part of a sidecar this helper reads. */
export interface RecordedBuild {
  version: string;
  npmIntegrity?: string;
  packedFromCommit?: string;
}

function triple(version: unknown, file: string): Triple {
  const m = typeof version === 'string' ? /^(\d+)\.(\d+)\.(\d+)$/.exec(version) : null;
  if (m === null) throw new Error(`${file}: version ${JSON.stringify(version)} is not three numbers (X.Y.Z)`);
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function compare(a: Triple, b: Triple): number {
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return 0;
}

/**
 * The dated release headings of a changelog text, in the order written.
 * A heading with no date, or with a placeholder in place of one, is not a
 * release heading.
 */
export function datedReleases(changelog: string, file = 'CHANGELOG.md'): string[] {
  const out: string[] = [];
  for (const m of changelog.matchAll(/^## \[([^\]\n]*)\] - \d{4}-\d{2}-\d{2}[ \t]*\r?$/gm)) {
    triple(m[1], file);
    out.push(m[1]);
  }
  return out;
}

/** The admitted range for a package.json version and a changelog text. */
export function recordedReleaseFrom(
  packageVersion: string,
  changelog: string,
  files: { package: string; changelog: string } = { package: 'package.json', changelog: 'CHANGELOG.md' },
): RecordedRelease {
  const current = triple(packageVersion, files.package);
  let previous: { version: string; numbers: Triple } | undefined;
  for (const version of datedReleases(changelog, files.changelog)) {
    const numbers = triple(version, files.changelog);
    if (compare(numbers, current) >= 0) continue;
    if (previous === undefined || compare(numbers, previous.numbers) > 0) previous = { version, numbers };
  }
  if (previous === undefined) {
    throw new Error(
      `${files.changelog}: no dated release heading (## [X.Y.Z] - YYYY-MM-DD) below ${packageVersion}, ` +
        `the version in ${files.package}, so the release before it is not known`,
    );
  }
  const floor = previous;
  return {
    current: packageVersion,
    previous: floor.version,
    range: `${floor.version} to ${packageVersion} (the release before the one ${files.package} names, and that one)`,
    admits(version: string, file: string): boolean {
      const numbers = triple(version, file);
      return compare(floor.numbers, numbers) <= 0 && compare(numbers, current) <= 0;
    },
  };
}

/** The admitted range for this repository: package.json and CHANGELOG.md as they are on disk. */
export function recordedRelease(): RecordedRelease {
  const pkg = JSON.parse(readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')) as { version: string };
  return recordedReleaseFrom(pkg.version, readFileSync(path.join(REPO_ROOT, 'CHANGELOG.md'), 'utf8'));
}

/**
 * What is wrong with the build a pinned sidecar names; empty when nothing is.
 *
 *  - Its version is outside the admitted range.
 *  - Its version is not `current` and it does not name a published build. A
 *    recording of an earlier version is a recording of a published build, so
 *    it carries `npmIntegrity` and no `packedFromCommit`.
 */
export function recordedBuildFaults(
  sidecarPath: string,
  sidecar: RecordedBuild,
  release: RecordedRelease,
  renderCommand: string,
): string[] {
  const faults: string[] = [];
  if (!release.admits(sidecar.version, sidecarPath)) {
    faults.push(
      `${sidecarPath} names version ${sidecar.version}, outside the admitted range ${release.range}: ` +
        `render it again with ${renderCommand}`,
    );
  }
  if (sidecar.version !== release.current) {
    if (sidecar.npmIntegrity === undefined) {
      faults.push(
        `${sidecarPath} names version ${sidecar.version}, earlier than ${release.current}, and carries no npmIntegrity: ` +
          `a recording of an earlier version is a recording of a published build; render it again with ${renderCommand}`,
      );
    }
    if (sidecar.packedFromCommit !== undefined) {
      faults.push(
        `${sidecarPath} names version ${sidecar.version}, earlier than ${release.current}, and carries packedFromCommit: ` +
          `a recording of an earlier version is a recording of a published build; render it again with ${renderCommand}`,
      );
    }
  }
  return faults;
}
