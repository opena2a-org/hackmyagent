/**
 * DEP-001's subject: every `package.json` in the scanned tree, and the lock
 * file that holds the dependency versions of each one (#1225).
 */
import * as path from 'path';
import { fs } from './tracked-fs';
import { countsAsUnread } from './coverage-ledger';

const MANIFEST = 'package.json';

/** The lock files a package manager writes beside a `package.json`, in the order they are looked for. */
const LOCK_FILES = ['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml'] as const;
type LockFileName = (typeof LOCK_FILES)[number];

type FileRead = { state: 'read'; content: string } | { state: 'absent' } | { state: 'unread' };

export interface ManifestLocks {
  /** Manifests with a lock file beside them. All paths are target-relative with `/` separators. */
  locked: string[];
  /** Workspace members recorded in the lock file of a workspace root above them. */
  recorded: Array<{ manifest: string; lockFile: string }>;
  /** Manifests with neither. */
  unlocked: string[];
  /** Whether a manifest, or a lock file that could settle one, could not be read. The coverage ledger names it. */
  unread: boolean;
  /** Whether a directory could not be listed. The coverage ledger names it. */
  unlisted: boolean;
}

/** The part of a directory entry this module reads. */
interface ListedEntry {
  name: string;
  isDirectory(): boolean;
  isFile(): boolean;
  isSymbolicLink(): boolean;
}

export interface ManifestLockDeps {
  readFile(filePath: string): Promise<FileRead>;
  /** Whether a listed entry may be opened: a FIFO or a device blocks the read. */
  isRegularFile(dir: string, entry: ListedEntry): Promise<boolean>;
  /** Whether a directory is the backup this run created, which holds copies of the tree's own files. */
  isOwnBackupDir(dir: string): Promise<boolean>;
}

/**
 * Find every `package.json` in the tree and the lock file of each.
 *
 * Every directory is entered, at any depth, except `node_modules` (what an
 * install wrote, held by the lock file of the package that installed it),
 * `.git`, and this run's own backup. A symbolic link to a directory is not
 * followed. The root manifest and its lock files are read by path, not from the
 * listing, so an unlistable root directory leaves the root's verdict as it was.
 */
export async function collectManifestLocks(targetDir: string, deps: ManifestLockDeps): Promise<ManifestLocks> {
  const result: ManifestLocks = { locked: [], recorded: [], unlocked: [], unread: false, unlisted: false };
  /** Content of each manifest that was read, by its directory ('' for the root). */
  const manifests = new Map<string, string>();
  /** The regular files among `LOCK_FILES` listed in each directory below the root. */
  const listedLocks = new Map<string, ReadonlySet<string>>();

  const root = await deps.readFile(path.join(targetDir, MANIFEST));
  if (root.state === 'read') manifests.set('', root.content);
  if (root.state === 'unread') result.unread = true;

  const pending = [''];
  while (pending.length > 0) {
    const rel = pending.pop() as string;
    const dir = path.join(targetDir, rel);
    let entries: ListedEntry[];
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch (err) {
      if (countsAsUnread((err as NodeJS.ErrnoException).code ?? '')) result.unlisted = true;
      continue;
    }
    const locks = new Set<string>();
    let hasManifest = false;
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (entry.name === 'node_modules' || entry.name === '.git') continue;
        if (await deps.isOwnBackupDir(path.join(dir, entry.name))) continue;
        pending.push(rel === '' ? entry.name : `${rel}/${entry.name}`);
      } else if (rel !== '' && (entry.name === MANIFEST || (LOCK_FILES as readonly string[]).includes(entry.name))) {
        if (!(await deps.isRegularFile(dir, entry))) continue;
        if (entry.name === MANIFEST) hasManifest = true;
        else locks.add(entry.name);
      }
    }
    if (rel === '') continue;
    listedLocks.set(rel, locks);
    if (!hasManifest) continue;
    const manifest = await deps.readFile(path.join(dir, MANIFEST));
    if (manifest.state === 'read') manifests.set(rel, manifest.content);
    if (manifest.state === 'unread') result.unread = true;
  }

  const lockReads = new Map<string, Promise<FileRead>>();
  const readLock = (dir: string, name: LockFileName): Promise<FileRead> => {
    if (dir !== '' && !listedLocks.get(dir)?.has(name)) return Promise.resolve({ state: 'absent' });
    const key = `${dir}/${name}`;
    let read = lockReads.get(key);
    if (!read) {
      read = deps.readFile(path.join(targetDir, dir, name));
      lockReads.set(key, read);
    }
    return read;
  };

  const membersByLock = new Map<string, (member: string) => boolean>();
  const recordsMember = (dir: string, name: LockFileName, content: string, member: string): boolean => {
    const key = `${dir}/${name}`;
    let records = membersByLock.get(key);
    if (!records) {
      records = memberLookup(name, content, manifests.get(dir));
      membersByLock.set(key, records);
    }
    return records(member);
  };

  for (const dir of [...manifests.keys()].sort()) {
    const manifest = dir === '' ? MANIFEST : `${dir}/${MANIFEST}`;
    let lockUnread = false;
    let lockedBeside = false;
    for (const name of LOCK_FILES) {
      const lock = await readLock(dir, name);
      if (lock.state === 'unread') lockUnread = true;
      if (lock.state !== 'read') continue;
      lockedBeside = true;
      break;
    }
    if (lockedBeside) {
      result.locked.push(manifest);
      continue;
    }

    let lockFile: string | undefined;
    for (let above = dir; above !== '' && lockFile === undefined; ) {
      above = above.includes('/') ? above.slice(0, above.lastIndexOf('/')) : '';
      // A lock file with no manifest beside it belongs to no workspace root.
      if (!manifests.has(above)) continue;
      const member = above === '' ? dir : dir.slice(above.length + 1);
      for (const name of LOCK_FILES) {
        const lock = await readLock(above, name);
        if (lock.state === 'unread') lockUnread = true;
        if (lock.state !== 'read' || !recordsMember(above, name, lock.content, member)) continue;
        lockFile = above === '' ? name : `${above}/${name}`;
        break;
      }
    }
    if (lockFile !== undefined) result.recorded.push({ manifest, lockFile });
    else if (lockUnread) result.unread = true;
    else result.unlocked.push(manifest);
  }
  return result;
}

/**
 * Which workspace members a workspace root's lock file holds the versions of.
 * npm and pnpm write each member's directory into the lock file. Yarn 1 does
 * not, so for `yarn.lock` the members are the ones the root manifest's
 * `workspaces` patterns name, which is what Yarn itself goes by.
 */
function memberLookup(name: LockFileName, lock: string, rootManifest: string | undefined): (member: string) => boolean {
  if (name === 'package-lock.json') {
    const packages = asRecord(asRecord(parseJson(lock))?.packages);
    return (member) => packages !== undefined && Object.prototype.hasOwnProperty.call(packages, member);
  }
  if (name === 'pnpm-lock.yaml') {
    const importers = pnpmImporters(lock);
    return (member) => importers.has(member);
  }
  const declared = asRecord(parseJson(rootManifest ?? ''))?.workspaces;
  const list = Array.isArray(declared) ? declared : asRecord(declared)?.packages;
  const patterns = (Array.isArray(list) ? list : []).filter((p): p is string => typeof p === 'string');
  const segments = (p: string): string[] => p.split('/').filter((s) => s !== '' && s !== '.');
  const include = patterns.filter((p) => !p.startsWith('!')).map(segments);
  const exclude = patterns.filter((p) => p.startsWith('!')).map((p) => segments(p.slice(1)));
  return (member) => {
    const parts = member.split('/');
    return include.some((p) => matchesPath(p, parts)) && !exclude.some((p) => matchesPath(p, parts));
  };
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

/** The directories under the top-level `importers:` key: its children, at two spaces of indent. */
function pnpmImporters(lock: string): ReadonlySet<string> {
  const found = new Set<string>();
  let inside = false;
  for (const line of lock.split(/\r?\n/)) {
    if (/^[^\s#]/.test(line)) inside = line.startsWith('importers:');
    else if (inside) {
      const key = /^ {2}(?:'([^']+)'|"([^"]+)"|([^\s'"#][^:]*)):(?:\s|$)/.exec(line);
      if (key) found.add(key[1] ?? key[2] ?? key[3]);
    }
  }
  return found;
}

/** `**` stands for any run of path segments, `*` for any run of characters inside one. */
function matchesPath(pattern: readonly string[], segments: readonly string[]): boolean {
  return matchesRun(pattern, segments, '**', (p, s) => matchesRun([...p], [...s], '*', (a, b) => a === b));
}

/** Match with one backtrack point, so the time is bounded by pattern length times input length. */
function matchesRun(
  pattern: readonly string[],
  input: readonly string[],
  star: string,
  same: (p: string, i: string) => boolean,
): boolean {
  let p = 0;
  let i = 0;
  let starAt = -1;
  let resumeAt = 0;
  while (i < input.length) {
    if (p < pattern.length && pattern[p] === star) {
      starAt = p++;
      resumeAt = i;
    } else if (p < pattern.length && same(pattern[p], input[i])) {
      p++;
      i++;
    } else if (starAt >= 0) {
      p = starAt + 1;
      i = ++resumeAt;
    } else {
      return false;
    }
  }
  while (pattern[p] === star) p++;
  return p === pattern.length;
}
