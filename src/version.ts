/**
 * The version this copy of hackmyagent reports.
 *
 * `package.json` carries the version of the last release until the next
 * release changes it, so a build of any later commit printed the same string
 * as the published package: `--version`, the `hackmyagentVersion` of a
 * `--json` document and the `Scanned with hackmyagent v...` footer could not
 * tell a report made by the release from one made by an unreleased commit.
 *
 * The build records what it was built from in `dist/integrity-manifest.json`
 * (`resolveBuildStamp` in nanomind-core/security/integrity-verifier.ts): a
 * build of a source checkout whose HEAD is not the release tag writes a
 * `build` field, and a release build writes none. The version reported is
 * the one in `package.json` with that field appended as semver build
 * metadata:
 *
 *   0.33.2                  the published package, or a build of the tag v0.33.2
 *   0.33.2+dev.5a87dd9a     a build of another commit
 *   0.33.2+dev              a build of a checkout whose commit git could not name
 *
 * Build metadata does not change which release the string parses as or how it
 * orders; it names the commit, which is what differs.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

/** The only values of a manifest's `build` field that reach a version string. */
const BUILD_STAMP_RE = /^dev(\.[0-9a-f]{7,64})?$/;

/**
 * `version` with the manifest's `build` field appended. A field of any other
 * shape is not appended: the string is printed to terminals and into JSON.
 */
export function versionOfBuild(version: string, build: unknown): string {
  return typeof build === 'string' && BUILD_STAMP_RE.test(build) ? `${version}+${build}` : version;
}

/**
 * The version to report for the package whose compiled modules are in
 * `distDir` and whose `package.json` carries `version`. With no manifest
 * there (the TypeScript sources run directly), or one written for another
 * version, it is `version` itself.
 */
export function reportedVersion(version: string, distDir: string): string {
  try {
    const manifest = JSON.parse(readFileSync(join(distDir, 'integrity-manifest.json'), 'utf-8')) as {
      version?: unknown;
      build?: unknown;
    };
    if (manifest && manifest.version === version) return versionOfBuild(version, manifest.build);
  } catch { /* no manifest: nothing was built here */ }
  return version;
}
