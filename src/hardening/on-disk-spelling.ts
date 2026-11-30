/**
 * The directory `secure` walks for a directory target, spelled as it is on
 * disk (#1151).
 *
 * On a case-insensitive or normalization-insensitive filesystem the same
 * directory can be typed in another letter case or Unicode form. The coverage
 * ledger and the containment checks compare each file's `realpath.native`
 * with the root, so a root in another spelling put every file outside the
 * tree: the scan read nothing and reported the score and exit code of an
 * empty tree.
 *
 * `fs.realpathSync` keeps the spelling as typed and `fs.realpathSync.native`
 * returns the one on disk. When they agree the path is returned as typed, so
 * a symlinked prefix the user named (a link to the project, a temporary
 * directory under a linked root) is not rewritten in what the report prints.
 * When they differ the on-disk path is returned. A path that cannot be
 * resolved is returned as typed, and the walk reports what it could read.
 *
 * The caller passes the two resolvers (`fs.realpathSync` and
 * `fs.realpathSync.native`), so this module holds no filesystem namespace of
 * its own and the choice can be tested on any filesystem.
 */

export interface RealpathFns {
  /** Resolves links, keeps the spelling as typed (`fs.realpathSync`). */
  typed: (p: string) => string;
  /** Resolves links, returns the spelling on disk (`fs.realpathSync.native`). */
  native: (p: string) => string;
}

export function onDiskSpelling(dir: string, fns: RealpathFns): string {
  let typed: string;
  let onDisk: string;
  try {
    typed = fns.typed(dir);
    onDisk = fns.native(dir);
  } catch {
    return dir;
  }
  return typed === onDisk ? dir : onDisk;
}
