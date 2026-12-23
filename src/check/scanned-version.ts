/**
 * The version of a package `check` downloaded, read from the `package.json`
 * inside the unpacked tarball, so the report names the release that was
 * scanned and not the one the registry calls latest.
 *
 * The text was written by whoever published the package. It is a label on the
 * report and nothing else reads it: no finding, score or exit code depends on
 * it. It is taken only when it has the characters of a version number, so it
 * can carry no spaces, line breaks or terminal controls into the header line.
 */
import { resolvePackageVersion } from '../registry/submissions';
import { readStaysInsideTree } from '../hardening/contain';
import { join } from 'path';

/** The characters npm accepts in a version, up to npm's own length limit. */
const VERSION_TEXT = /^\d[0-9A-Za-z.+-]{0,255}$/;

/** The version in `<packageDir>/package.json`, or undefined when it states none that can be shown. */
export function scannedPackageVersion(packageDir: string): string | undefined {
  if (!readStaysInsideTree(join(packageDir, 'package.json'), packageDir).ok) return undefined;
  const stated: unknown = resolvePackageVersion(packageDir);
  if (typeof stated !== 'string') return undefined;
  // npm reads `v1.2.3` and `=1.2.3` as 1.2.3.
  const version = stated.trim().replace(/^[v=]+/, '');
  return VERSION_TEXT.test(version) ? version : undefined;
}
