/**
 * The version an unpacked npm tarball states in its own `package.json`, so
 * `check <npm-package>` can name the version it scanned.
 *
 * Display only. The value is the publisher's text: it labels the report and
 * never decides what is scanned or reported. A manifest that is missing, is
 * not JSON, or carries no non-empty string `version` yields `undefined`, and
 * the report reads as it did before.
 *
 * The read is raw `fs`, off the coverage ledger on purpose: it is not a scan
 * read and must not move the scan's file counts. It is confined at the site:
 * a `package.json` that resolves outside the unpacked tree, is not a regular
 * file, or is larger than any real manifest is not read.
 */

import { readFile, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { readStaysInsideTree } from '../hardening/contain';

/** Longer than any real version; a value past this is not shown. */
export const NPM_VERSION_MAX_LENGTH = 256;

/** Larger than any real package manifest; a file past this is not read. */
export const NPM_MANIFEST_MAX_BYTES = 1024 * 1024;

export async function readNpmPackageVersion(packageDir: string): Promise<string | undefined> {
  const manifestPath = join(packageDir, 'package.json');
  if (!readStaysInsideTree(manifestPath, packageDir).ok) return undefined;
  let manifest: unknown;
  try {
    const info = await stat(manifestPath);
    if (!info.isFile() || info.size > NPM_MANIFEST_MAX_BYTES) return undefined;
    manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  } catch {
    return undefined;
  }
  if (typeof manifest !== 'object' || manifest === null || Array.isArray(manifest)) return undefined;
  const version = (manifest as { version?: unknown }).version;
  if (typeof version !== 'string') return undefined;
  const trimmed = version.trim();
  if (trimmed.length === 0 || trimmed.length > NPM_VERSION_MAX_LENGTH) return undefined;
  return trimmed;
}
