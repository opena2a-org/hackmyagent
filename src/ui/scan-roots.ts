/**
 * The roots of one scan, for reading a finding's absolute path against the
 * artifacts of that scan (#1024).
 *
 * A finding can carry the scanned directory in more than one spelling: the
 * one the scan was started with, made absolute, and the ones the disk reports
 * for it. They differ when the directory is reached through a symbolic link,
 * or typed in another letter case on a filesystem that folds case. The caller
 * of a scan takes them here, once, and hands them to the intent reconcilers
 * of `artifact-intent.ts`, which read no disk themselves.
 *
 * The caller passes the two resolvers, as it does to `onDiskSpelling`, so
 * this module holds no filesystem namespace of its own and the roots can be
 * tested on any filesystem.
 */

import * as path from 'node:path';
import type { RealpathFns } from '../hardening/on-disk-spelling';

/**
 * The scanned directory made absolute, then its real path in the spelling as
 * typed, then its real path in the spelling on disk, each kept when it is not
 * already in the list. A resolver that throws adds nothing, so a directory
 * whose real path cannot be read gives its absolute path alone.
 */
export function scanRootsOf(directory: string, fns: RealpathFns): string[] {
  const resolved = path.resolve(directory);
  const roots = [resolved];
  for (const resolver of [fns.typed, fns.native]) {
    let real: string;
    try {
      real = resolver(resolved);
    } catch {
      continue;
    }
    if (!roots.includes(real)) roots.push(real);
  }
  return roots;
}
