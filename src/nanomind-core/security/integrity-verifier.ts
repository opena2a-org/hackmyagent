/**
 * NanoMind Integrity Verifier
 *
 * Startup integrity verification that runs BEFORE any scanning or model loading.
 * Detects tampering of the CLI binary, NanoMind model files, and rule manifests.
 *
 * Limit: the manifest is a file in the package and is not signed yet (the
 * build writes it without a signing key and the CLI verifies without one).
 * The check catches a dist/ file the manifest lists that was changed or
 * deleted after the build, and a manifest whose version or hashes do not
 * match the installed files. It does not catch a change made together with a
 * regenerated manifest, and when no manifest is accepted (see loadManifest)
 * it reports CLEAN as dev mode, except that a symlink in place of the
 * manifest is QUARANTINE outside a source checkout (see verifyAll). A listed
 * file whose first line `#!/usr/bin/env node` was replaced by another `#!`
 * line that runs node with no arguments passes when the rest of the file is
 * unchanged, because a package manager can rewrite that line on install (see
 * differsOnlyInNodeShebang).
 *
 * Three outcomes:
 *   CLEAN      -- All checks pass, proceed normally
 *   DEGRADE    -- Model integrity failed, fall back to heuristic scanning (warn user)
 *   QUARANTINE -- Package/dist integrity failed, refuse to output, exit code 3
 *
 * Design constraints:
 *   - Must complete in < 5ms for unmodified installations
 *   - Uses SHA-256 for all hashes, HMAC-SHA256 as Ed25519 fallback
 *   - Bounded, hash-linked event log of each result (append-only JSONL, rotated by size)
 *   - Model hash verified BEFORE loading into memory
 */

import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import {
  readFileSync, existsSync, appendFileSync, mkdirSync, readdirSync, lstatSync,
  openSync, fstatSync, readSync, closeSync, renameSync, unlinkSync, statSync,
} from 'node:fs';
import { join, dirname, isAbsolute } from 'node:path';
import { homedir } from 'node:os';
import { escapePathForDisplay, escapeForDisplay } from '../../ui/display-safe';

// ============================================================================
// Types
// ============================================================================

export type IntegrityStatus = 'CLEAN' | 'QUARANTINE' | 'DEGRADE';

export interface IntegrityCheck {
  name: string;
  passed: boolean;
  reason?: string;
}

export interface IntegrityResult {
  status: IntegrityStatus;
  checks: IntegrityCheck[];
  durationMs: number;
}

export interface IntegrityManifest {
  version: string;
  files: Record<string, string>;        // relative path -> SHA-256 hash
  modelHash?: string;                    // expected GGUF model hash
  ruleCategories?: number;               // expected rule category count
  /**
   * Set only by a build of a source checkout whose HEAD is not the commit of
   * the release tag `v<version>`: `dev.<commit>`, or `dev` when git could not
   * name the commit. A release build and the published package carry no such
   * field. `src/version.ts` appends it to the version the CLI reports.
   */
  build?: string;
  signature?: string;                    // HMAC-SHA256 or Ed25519 signature (hex)
}

export interface TamperEvent {
  seq: number;
  timestamp: string;
  eventType: 'startup' | 'check_pass' | 'check_fail' | 'tamper_detected' | 'degraded' | 'quarantine';
  detail: string;
  prevHash: string;                      // SHA-256 of previous event JSON (empty string for genesis)
}

// ============================================================================
// Constants
// ============================================================================

const NANOMIND_DIR = join(homedir(), '.nanomind');
const MODELS_DIR = join(NANOMIND_DIR, 'models');
/** Moves the event log off ~/.nanomind when it holds an absolute path. */
export const EVENT_CHAIN_PATH_ENV = 'NANOMIND_EVENT_CHAIN_PATH';
// About 5,000 events per segment at roughly 200 bytes each; one rotated
// segment is kept, so the live log and the rotated segment together hold
// about 2 MiB on disk. The upgrade case is the exception: a log written
// before this cap existed that is between 1 MiB and 2 MiB at its first
// rotation is kept as the rotated segment, so until the next rotation the
// two files can hold up to 3 MiB. One past 2 MiB is removed instead.
export const EVENT_CHAIN_MAX_BYTES = 1024 * 1024;
const TAIL_CHUNK_BYTES = 4096;
// An append holds `<path>.lock` from reading the last event to writing the
// next. It waits up to EVENT_CHAIN_LOCK_WAIT_MS for another process's lock,
// checking every EVENT_CHAIN_LOCK_RETRY_MS, and removes a lock older than
// EVENT_CHAIN_LOCK_STALE_MS, which a process that ended mid-append left.
const EVENT_CHAIN_LOCK_WAIT_MS = 2000;
const EVENT_CHAIN_LOCK_RETRY_MS = 2;
const EVENT_CHAIN_LOCK_STALE_MS = 5000;
// How many times one append reads the end of the log and tries to rotate it.
// A rotation is given up when the live log is no longer the file that was
// read (see EventChain.rotate); the append then reads the log again. After
// the last time the log is treated as one whose rotation failed.
const EVENT_CHAIN_ROTATE_ATTEMPTS = 3;
// No leading dot: the release artifact review (scripts/release-artifact-review.mjs)
// refuses any dotfile entry in the published tarball, and this file ships in it.
const MANIFEST_FILENAME = 'integrity-manifest.json';
const GENESIS_PREV_HASH = '0'.repeat(64);
// The first line of the built entry files (dist/cli.js, dist/arp/cli/index.js).
// tsc copies it from the source file, and the manifest hashes it with the rest
// of the file.
const BUILD_SHEBANG = Buffer.from('#!/usr/bin/env node');
// A `#!` line that runs node with no arguments: an absolute path whose last
// segment is node or nodejs, or one whose last segment is env followed by
// node or nodejs.
const NODE_SHEBANG = /^#![ \t]*\/(?:[^\s/]*\/)*(?:env[ \t]+)?node(?:js)?[ \t]*\r?$/;

// ============================================================================
// SHA-256 Utilities
// ============================================================================

export function sha256(data: string | Buffer): string {
  return createHash('sha256').update(data).digest('hex');
}

export function sha256File(filePath: string): string {
  const content = readFileSync(filePath);
  return sha256(content);
}

/**
 * HMAC-SHA256 signature (fallback when Ed25519 keys are unavailable).
 * In production with Ed25519 keys, this would be replaced by Ed25519 sign/verify.
 */
export function hmacSign(data: string, key: string): string {
  return createHmac('sha256', key).update(data).digest('hex');
}

export function hmacVerify(data: string, key: string, expectedSig: string): boolean {
  const computed = hmacSign(data, key);
  if (computed.length !== expectedSig.length) return false;
  try {
    return timingSafeEqual(Buffer.from(computed, 'hex'), Buffer.from(expectedSig, 'hex'));
  } catch {
    return false;
  }
}

// ============================================================================
// Manifest Operations
// ============================================================================

/**
 * Load the integrity manifest. The build script writes it to
 * `<packageRoot>/dist/integrity-manifest.json` (so it ships inside the
 * `dist/` tree that gets published). Look there first, then fall back to
 * `<packageRoot>/integrity-manifest.json` for any consumer that places
 * the manifest at the package root.
 *
 * Returns null when:
 *   - no manifest exists (first run or dev mode), or
 *   - a manifest path resolves to a symlink (rejected as a supply-chain
 *     attack vector — an attacker with write access to the install dir
 *     could redirect manifest resolution to an attacker-controlled file).
 *
 * Symlink rejection writes a stderr warning at every probed location so
 * the rejection is visible to operators. When no other manifest is accepted,
 * verifyAll reports QUARANTINE, or dev-mode CLEAN in a source checkout, where
 * a developer may have linked the manifest.
 *
 * `manifestSymlinkRejection` carries the rejected path to verifyAll so the
 * manifest_load check can record it.
 */
export function loadManifest(packageRoot: string): IntegrityManifest | null {
  const candidates = [
    join(packageRoot, 'dist', MANIFEST_FILENAME),
    join(packageRoot, MANIFEST_FILENAME),
  ];
  manifestSymlinkRejection = null;
  for (const manifestPath of candidates) {
    // lstat (NOT stat) so we see the link itself, not its target. A broken
    // symlink (target missing) still trips this branch — existsSync follows
    // links and returns false on broken links, so we must lstat first.
    let stat: ReturnType<typeof lstatSync> | null = null;
    try {
      stat = lstatSync(manifestPath);
    } catch (err) {
      // ENOENT and friends: nothing at this path. Try the next candidate.
      // Any other error (EACCES, etc.) we also skip — manifest unavailable
      // here, but we don't want to crash the verifier on permission errors;
      // the next candidate or the null return will surface dev-mode.
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ENOENT') continue;
      // Surface non-ENOENT errors to stderr so they're not silently swallowed
      // (per feedback_iife_after_parseasync_timing_trap.md — bare catch{} is
      // the silent-no-op mechanism we explicitly avoid).
      process.stderr.write(
        `INTEGRITY MANIFEST READ ERROR at ${escapePathForDisplay(manifestPath)}: ${escapeForDisplay((err as Error).message)}\n`,
      );
      continue;
    }
    if (stat.isSymbolicLink()) {
      process.stderr.write(
        `INTEGRITY MANIFEST REJECTED: symlink at ${escapePathForDisplay(manifestPath)} (manifests must be regular files)\n`,
      );
      manifestSymlinkRejection = manifestPath;
      continue;
    }
    if (!stat.isFile()) {
      // Not a regular file (could be a directory, socket, fifo, etc.)
      process.stderr.write(
        `INTEGRITY MANIFEST REJECTED: not a regular file at ${escapePathForDisplay(manifestPath)}\n`,
      );
      continue;
    }
    try {
      const raw = readFileSync(manifestPath, 'utf-8');
      return JSON.parse(raw) as IntegrityManifest;
    } catch (err) {
      // Surface the parse / read failure so a malformed manifest doesn't
      // silently downgrade to dev-mode.
      process.stderr.write(
        `INTEGRITY MANIFEST PARSE ERROR at ${escapePathForDisplay(manifestPath)}: ${escapeForDisplay((err as Error).message)}\n`,
      );
      continue;
    }
  }
  return null;
}

/** Module-scoped flag so verifyAll can report manifest-rejected-by-symlink. */
let manifestSymlinkRejection: string | null = null;

/**
 * Generate a manifest from the current state of dist/ files.
 * Used during build/publish to create the signed manifest.
 *
 * The manifest is derived only from `<packageRoot>/package.json` and the
 * bytes under `<packageRoot>/dist/`. It never reads the builder's home
 * directory: a model file cached in the builder's `~/.nanomind/models/` is
 * not shipped, so hashing it would make the published manifest (and every
 * digest taken of it) depend on whichever machine ran the build. No
 * `modelHash` is written here for that reason.
 *
 * One more input, read from the source and not from the machine: when
 * `<packageRoot>` is a git checkout whose HEAD is not the release tag, the
 * manifest records the commit as `build` (see `resolveBuildStamp`). A build
 * of the release tag, or of a tree with no `.git`, writes the same manifest
 * as before.
 */
export function generateManifest(
  packageRoot: string,
  signingKey?: string,
  git: GitRunner = runGit,
): IntegrityManifest {
  const pkgJsonPath = join(packageRoot, 'package.json');
  const pkgJson = JSON.parse(readFileSync(pkgJsonPath, 'utf-8'));
  const distDir = join(packageRoot, 'dist');
  const files: Record<string, string> = {};

  if (existsSync(distDir)) {
    collectFileHashes(distDir, distDir, files);
  }

  const manifest: IntegrityManifest = {
    version: pkgJson.version as string,
    files,
  };

  const build = resolveBuildStamp(packageRoot, manifest.version, git);
  if (build) manifest.build = build;

  // Sign if key provided
  if (signingKey) {
    const payload = canonicalManifestPayload(manifest);
    manifest.signature = hmacSign(payload, signingKey);
  }

  return manifest;
}

/** Runs `git` against one repository and returns its stdout, or null when it did not run. */
export type GitRunner = (gitDir: string, args: string[]) => string | null;

/**
 * `git` on the checkout being built, and on no other repository: `--git-dir`
 * names it, and every `GIT_*` variable is dropped, so a build started from a
 * hook of another repository (which sets `GIT_DIR`) does not record that
 * repository's commit.
 */
const runGit: GitRunner = (gitDir, args) => {
  const env: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (!/^GIT_/i.test(key)) env[key] = value;
  }
  try {
    const res = spawnSync('git', [`--git-dir=${gitDir}`, ...args], {
      env,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 10_000,
      windowsHide: true,
    });
    return res && typeof res.stdout === 'string' ? res.stdout : null;
  } catch {
    return null;
  }
};

/** A release version as `package.json` carries it; nothing else is put in a tag name. */
const RELEASE_VERSION_RE = /^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/;
const GIT_OBJECT_NAME_RE = /^[0-9a-f]{40,64}$/;
/** Hex digits of the commit a build stamp shows. */
const BUILD_COMMIT_DIGITS = 8;

/**
 * What tells a build of `<packageRoot>` from the release `version` names.
 *
 *   undefined        no `.git` beside package.json (a tarball, a container
 *                    build), or HEAD is the commit of the tag `v<version>`
 *   dev.<commit>     a checkout of any other commit
 *   dev              a checkout whose commit git could not name
 *
 * `package.json` keeps the version of the last release until the next one,
 * so without this a build of a later commit reported the release's version.
 * Only a build runs it: the installed CLI reads the result from the manifest
 * and never starts git for it.
 */
export function resolveBuildStamp(
  packageRoot: string,
  version: string,
  git: GitRunner = runGit,
): string | undefined {
  const gitDir = join(packageRoot, '.git');
  if (!existsSync(gitDir)) return undefined;
  if (typeof version !== 'string' || !RELEASE_VERSION_RE.test(version)) return 'dev';

  // One call answers both questions. git prints one line per revision: the
  // commit of HEAD, then the commit of the release tag, or the argument back
  // when the checkout has no such tag.
  const out = git(gitDir, ['rev-parse', 'HEAD', `refs/tags/v${version}^{commit}`]);
  const [head = '', tagged = ''] = (out ?? '').split('\n').map((line) => line.trim());
  if (!GIT_OBJECT_NAME_RE.test(head)) return 'dev';
  if (head === tagged) return undefined;
  return `dev.${head.slice(0, BUILD_COMMIT_DIGITS)}`;
}

function collectFileHashes(
  baseDir: string,
  currentDir: string,
  out: Record<string, string>,
): void {
  const entries = readdirSync(currentDir, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = join(currentDir, entry.name);
    if (entry.isDirectory()) {
      collectFileHashes(baseDir, fullPath, out);
    } else if (entry.isFile()) {
      const relative = fullPath.slice(baseDir.length + 1);
      // Skip the manifest itself: it can't reference its own post-write
      // hash (chicken-and-egg). On re-builds this would put a fresh
      // install into permanent QUARANTINE because the stored hash from
      // the previous build never matches the freshly-written manifest.
      if (relative === MANIFEST_FILENAME) continue;
      out[relative] = sha256File(fullPath);
    }
  }
}

function canonicalManifestPayload(manifest: IntegrityManifest): string {
  // Exclude the signature field itself from the payload
  const { signature: _, ...rest } = manifest;
  return JSON.stringify(rest, Object.keys(rest).sort());
}

// ============================================================================
// Integrity Event Log (hash-linked, bounded)
// ============================================================================

export interface EventChainOptions {
  /** Size at which the live log is rotated (defaults to EVENT_CHAIN_MAX_BYTES). */
  maxBytes?: number;
}

/**
 * The log an EventChain opens when it is given no path: the absolute path in
 * $NANOMIND_EVENT_CHAIN_PATH, else ~/.nanomind/integrity-events.jsonl. A
 * relative value is ignored, so the log is never written under the directory
 * a scan runs in. The test suite sets it per test file (vitest.setup.ts), so
 * a CLI run it spawns with the worker's environment does not append to the
 * developer's own log.
 */
export function defaultEventChainPath(): string {
  const fromEnv = process.env[EVENT_CHAIN_PATH_ENV];
  if (fromEnv && isAbsolute(fromEnv)) return fromEnv;
  return join(homedir(), '.nanomind', 'integrity-events.jsonl');
}

// Set when this process has written the stderr line for a failed rotation,
// and the one for a live log that could not be emptied. Each is written once
// per process: verifyAll() appends on every start and every scan, and a
// rotation that fails once fails on each of them.
let rotationFailureReported = false;
let restartFailureReported = false;

/** The errno code of a failed file operation, for a stderr line. */
function errorCode(err: unknown): string {
  return escapeForDisplay(String((err as NodeJS.ErrnoException)?.code ?? 'unknown error'));
}

/**
 * The live log as readTail() found it: which file it was and how long.
 * rotate() compares it with the file at the live path before it moves or
 * removes anything.
 */
interface LiveLogSeen {
  dev: bigint;
  ino: bigint;
  size: number;
}

/** Blocks this thread for `ms` milliseconds. */
function sleepSync(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/**
 * Append-only JSONL log of startup integrity results. Each event carries the
 * SHA-256 of the previous one, so verify() can find a corrupted, dropped or
 * edited line. The hash is unkeyed and nothing verifies the log at startup:
 * anyone who can write the file can also rewrite every hash after an edit,
 * so this is a diagnostic record, not tamper-evidence.
 *
 * The log is bounded. When the next line would take the live file past
 * maxBytes, the file moves to `<path>.1` (replacing the previous one) and a
 * new chain starts at seq 0 with the genesis prevHash, so each segment
 * verifies on its own and, after the first rotation, the two files together
 * stay under about 2 x maxBytes. A file written before the bound existed is
 * handled at its first rotation: past 2 x maxBytes it is removed rather than
 * kept as `<path>.1`; between maxBytes and 2 x maxBytes it is kept, so the
 * two files can total up to 3 x maxBytes until the next rotation.
 *
 * When the rotation fails (`<path>.1` is a directory, the directory is not
 * writable) the log is still bounded, and it drops its oldest events, never
 * the new one. While the new line keeps the live file within 2 x maxBytes it
 * is appended, linked to the previous event. The append that would take the
 * file past 2 x maxBytes empties it in place instead and writes its event as
 * the first of a new chain (seq 0, the genesis prevHash), as after a
 * rotation; the events that were in the file are lost and none is kept in
 * `<path>.1`. The first failed rotation in a process writes one stderr line
 * that names both paths and that byte count; later ones are silent. A single
 * event longer than 2 x maxBytes is still written, alone in the file. If the
 * file cannot be emptied either, the event is appended to it, past the
 * bound, and one more stderr line says so; if it cannot be written, append()
 * throws, as it does for any failed write, and returns no event.
 *
 * Processes that share the log (several scans started together under one
 * HOME) take turns: an append holds `<path>.lock` from reading the last event
 * to writing its own, so two appends that hold it do not link to the same
 * event. An append that cannot take the lock appends without it (see
 * acquireLock).
 *
 * The lock is not the only guard of `<path>.1`. An append that runs without
 * it, or whose lock was removed as stale while it still ran, can read the
 * log, and then another process rotates it and starts a new one. Moving the
 * file at the live path then would put that new, one-event log over the
 * segment just rotated. So rotate() looks at the live path again just before
 * it moves or removes the file, and does neither unless it is still the file
 * that was read, at the size that was read; the append then reads the log
 * again and links to what is there now. The look and the move are two calls,
 * so this narrows the time in which a second process can do that to the time
 * between them; the lock is what excludes it. A log that is another file at
 * every look (EVENT_CHAIN_ROTATE_ATTEMPTS of them) is handled as one whose
 * rotation failed, so the bound of 2 x maxBytes holds for it too.
 */
export class EventChain {
  private chainPath: string;
  private maxBytes: number;

  constructor(chainPath: string = defaultEventChainPath(), options: EventChainOptions = {}) {
    this.chainPath = chainPath;
    this.maxBytes = options.maxBytes ?? EVENT_CHAIN_MAX_BYTES;
  }

  /** Path of the most recent rotated segment. */
  get rotatedPath(): string {
    return `${this.chainPath}.1`;
  }

  /** Path of the file an append holds while it reads the tail and writes. */
  get lockPath(): string {
    return `${this.chainPath}.lock`;
  }

  /**
   * Append an event. Reads only the tail of the log to link to the previous
   * event, and rotates the log first when this line would exceed maxBytes.
   * When the rotation fails, the line is appended while it keeps the log
   * within 2 x maxBytes; past that the log is emptied and the event starts a
   * new chain (see the class comment). The read, the rotation, the emptying
   * and the write happen under the append lock, so two processes that share
   * the log do not both start it anew.
   *
   * The event returned is always one that was written. A write that fails
   * throws (after the lock is released), whether it follows a rotation, an
   * emptying or neither; after an emptying the log is then left empty.
   */
  append(eventType: TamperEvent['eventType'], detail: string): TamperEvent {
    const dir = dirname(this.chainPath);
    if (!existsSync(dir)) {
      mkdirSync(dir, { recursive: true });
    }
    const release = this.acquireLock();
    try {
      const timestamp = new Date().toISOString();
      const event = this.nextEvent((prev) => ({
        seq: prev ? prev.seq + 1 : 0,
        timestamp,
        eventType,
        detail,
        prevHash: prev ? sha256(JSON.stringify(prev)) : GENESIS_PREV_HASH,
      }));
      appendFileSync(this.chainPath, JSON.stringify(event) + '\n', 'utf-8');
      return event;
    } finally {
      release?.();
    }
  }

  /**
   * The event append() writes: linked to the last event of the live log, or
   * the first of a new chain when the log was rotated, removed or emptied to
   * make room for it.
   *
   * When rotate() finds that the live log is not the file read here any more
   * (another process rotated it or appended to it in between), nothing is
   * moved and the log is read again, up to EVENT_CHAIN_ROTATE_ATTEMPTS times
   * in all. If it changed every time, the log is handled as after a failed
   * rotation, without the stderr line: the event is appended, linked to the
   * last event read, while that keeps the log within 2 x maxBytes, and the
   * next append rotates the log; past 2 x maxBytes the log is emptied and
   * the event starts a new chain. The log therefore stays bounded where the
   * file never compares equal to the one read (for example on a filesystem
   * whose file numbers are not stable).
   */
  private nextEvent(linkTo: (prev: TamperEvent | null) => TamperEvent): TamperEvent {
    for (let attempt = 1; ; attempt++) {
      const { last, seen } = this.readTail();
      const event = linkTo(last);
      if (!seen || seen.size === 0) return event;
      const sizeAfter = seen.size + Buffer.byteLength(JSON.stringify(event)) + 1;
      if (sizeAfter <= this.maxBytes) return event;

      const rotated = this.rotate(seen);
      if (rotated === 'changed' && attempt < EVENT_CHAIN_ROTATE_ATTEMPTS) continue;
      if (rotated === true || (sizeAfter > this.maxBytes * 2 && this.empty())) return linkTo(null);
      return event;
    }
  }

  /**
   * Take the append lock by creating `<path>.lock` exclusively, and return
   * the function that releases it. Returns null, and the caller appends
   * without the lock as it did before the lock existed, when the lock file
   * cannot be created (the directory is not writable) or another process
   * still holds it after EVENT_CHAIN_LOCK_WAIT_MS. Nothing is thrown, for
   * the reason rotate() gives.
   */
  private acquireLock(): (() => void) | null {
    const deadline = Date.now() + EVENT_CHAIN_LOCK_WAIT_MS;
    for (;;) {
      try {
        closeSync(openSync(this.lockPath, 'wx'));
        return () => {
          try {
            unlinkSync(this.lockPath);
          } catch {
            // Already removed as stale by another process.
          }
        };
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== 'EEXIST') return null;
      }
      if (this.removeStaleLock()) continue;
      if (Date.now() >= deadline) return null;
      sleepSync(EVENT_CHAIN_LOCK_RETRY_MS);
    }
  }

  /**
   * Remove the lock file when it is older than EVENT_CHAIN_LOCK_STALE_MS.
   * Returns true when this call removed it.
   */
  private removeStaleLock(): boolean {
    try {
      if (Date.now() - statSync(this.lockPath).mtimeMs <= EVENT_CHAIN_LOCK_STALE_MS) return false;
      unlinkSync(this.lockPath);
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Read all events from the live log (bounded by maxBytes).
   */
  readAll(): TamperEvent[] {
    if (!existsSync(this.chainPath)) return [];
    const raw = readFileSync(this.chainPath, 'utf-8').trim();
    if (!raw) return [];
    return raw.split('\n').map(line => JSON.parse(line) as TamperEvent);
  }

  /**
   * Get the last event in the live log, reading only the end of the file.
   */
  getLastEvent(): TamperEvent | null {
    return this.readTail().last;
  }

  /**
   * Read the last line without reading the whole file, and say which file
   * was read and how long it was (`seen`, null when there is no live log):
   * start with the final TAIL_CHUNK_BYTES and double until a line break
   * before the last line (or the start of the file) is in the window.
   */
  private readTail(): { last: TamperEvent | null; seen: LiveLogSeen | null } {
    let fd: number;
    try {
      fd = openSync(this.chainPath, 'r');
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { last: null, seen: null };
      throw err;
    }
    try {
      const stat = fstatSync(fd, { bigint: true });
      const size = Number(stat.size);
      const seen: LiveLogSeen = { dev: stat.dev, ino: stat.ino, size };
      let window = TAIL_CHUNK_BYTES;
      for (;;) {
        const start = Math.max(0, size - window);
        const buf = Buffer.alloc(size - start);
        readSync(fd, buf, 0, buf.length, start);
        // A byte 0x0A never occurs inside a multi-byte UTF-8 sequence, so a
        // character split at `start` can only sit before the line break.
        const text = buf.toString('utf-8').trimEnd();
        const lineStart = text.lastIndexOf('\n') + 1;
        if (lineStart > 0 || start === 0) {
          const line = text.slice(lineStart).trim();
          return { last: line ? (JSON.parse(line) as TamperEvent) : null, seen };
        }
        window *= 2;
      }
    } finally {
      closeSync(fd);
    }
  }

  /**
   * Move the live log aside so a new chain can start. Returns true when the
   * live path is clear: rotated, removed, or already gone because another
   * process rotated it first.
   *
   * `seen` is the file readTail() read. Just before the move (or the removal
   * of a log past 2 x maxBytes) the live path is looked at again, and when it
   * holds another file, or the same file at another size, nothing is moved or
   * removed and 'changed' is returned: another process rotated or wrote the
   * log since it was read, and the file there now is not the one this append
   * measured. Without that, the second of two processes that read the same
   * full log would move the log the first one had just started, one event
   * long, over the `<path>.1` the first one had just written. The caller
   * reads the log again.
   *
   * A rotation that fails for any other reason (`<path>.1` is a directory,
   * the directory is not writable) returns false and leaves the live log
   * where it is. The caller then appends to it,
   * linked to the event it already read, while that keeps the live log
   * within 2 x maxBytes; the append that would pass 2 x maxBytes empties the
   * live log instead (see empty()) and starts a new chain, so the oldest
   * events are dropped and the new one is kept. The first time it returns
   * false, once per process, it writes one stderr line that names the log,
   * `<path>.1` and the number of bytes 2 x maxBytes is. Nothing is thrown:
   * verifyAll() appends its result before returning it, and an error here
   * would turn a passed integrity check into a skipped one.
   */
  private rotate(seen: LiveLogSeen): boolean | 'changed' {
    try {
      const now = statSync(this.chainPath, { bigint: true });
      if (now.dev !== seen.dev || now.ino !== seen.ino || Number(now.size) !== seen.size) return 'changed';
      if (seen.size > this.maxBytes * 2) {
        unlinkSync(this.chainPath);
      } else {
        renameSync(this.chainPath, this.rotatedPath);
      }
      return true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return true;
      if (!rotationFailureReported) {
        rotationFailureReported = true;
        process.stderr.write(
          `INTEGRITY EVENT LOG ROTATION FAILED (${errorCode(err)}): ${escapePathForDisplay(this.chainPath)} ` +
          `was not rotated to ${escapePathForDisplay(this.rotatedPath)}; its oldest events are dropped ` +
          `once it reaches ${this.maxBytes * 2} bytes\n`,
        );
      }
      return false;
    }
  }

  /**
   * Empty the live log in place, for the append that would take it past
   * 2 x maxBytes after a failed rotation. Returns true when the file is
   * empty (or was created empty), so the caller writes its event as the
   * first of a new chain. The caller holds the append lock. The file is
   * emptied and then appended to, not rewritten from offset 0, so two
   * processes that could not take the lock still write whole lines.
   *
   * Returns false, with the file as it was, when it cannot be opened for
   * that (it is marked append-only, for example). The caller then appends,
   * linked to the event it already read, so the new event is not lost and the
   * log grows past the bound (until an append can remove it, as rotate()
   * does for a log past 2 x maxBytes); the first time, once per process, one
   * stderr line says so. Nothing is thrown, for the reason rotate() gives.
   */
  private empty(): boolean {
    try {
      closeSync(openSync(this.chainPath, 'w'));
      return true;
    } catch (err) {
      if (!restartFailureReported) {
        restartFailureReported = true;
        process.stderr.write(
          `INTEGRITY EVENT LOG NOT EMPTIED (${errorCode(err)}): ${escapePathForDisplay(this.chainPath)} ` +
          `could not be started anew; new events are appended to it, past ${this.maxBytes * 2} bytes\n`,
        );
      }
      return false;
    }
  }

  /**
   * Verify the live log's chain is intact. Returns the index of the first
   * broken link, or -1 if the chain is valid.
   *
   * Detects:
   *   - Modified events (prevHash mismatch)
   *   - Truncated chains (missing events break the link)
   *   - Inserted events (sequence number gaps or hash mismatches)
   */
  verify(): { valid: boolean; brokenAt: number; reason?: string } {
    const events = this.readAll();
    if (events.length === 0) {
      return { valid: true, brokenAt: -1 };
    }

    // Genesis event must reference the zero hash
    if (events[0].prevHash !== GENESIS_PREV_HASH) {
      return { valid: false, brokenAt: 0, reason: 'Genesis event has wrong prevHash' };
    }

    if (events[0].seq !== 0) {
      return { valid: false, brokenAt: 0, reason: 'Genesis event has wrong sequence number' };
    }

    for (let i = 1; i < events.length; i++) {
      const expectedPrevHash = sha256(JSON.stringify(events[i - 1]));
      if (events[i].prevHash !== expectedPrevHash) {
        return {
          valid: false,
          brokenAt: i,
          reason: `Event ${i}: prevHash mismatch (expected ${expectedPrevHash.slice(0, 16)}..., got ${events[i].prevHash.slice(0, 16)}...)`,
        };
      }
      if (events[i].seq !== i) {
        return {
          valid: false,
          brokenAt: i,
          reason: `Event ${i}: sequence number mismatch (expected ${i}, got ${events[i].seq})`,
        };
      }
    }

    return { valid: true, brokenAt: -1 };
  }
}

// ============================================================================
// Individual Integrity Checks
// ============================================================================

/**
 * True when `content` differs from the build only in a first line that runs
 * node: the file starts with a `#!` line matching NODE_SHEBANG, and the file
 * with that line put back to BUILD_SHEBANG hashes to `expectedHash`.
 *
 * A package manager can rewrite the `#!` line of an installed CLI to name its
 * own node: the Homebrew formula install in #1145 changed dist/cli.js to start
 * with `#!/opt/homebrew/opt/node/bin/node`, and the check reported the file as
 * tampered. A first line that runs another interpreter, or node with an
 * argument such as `--require`, does not match NODE_SHEBANG, and a change
 * after the first line does not reproduce the hash, so both are still
 * reported. If the source files' first line changes, BUILD_SHEBANG has to
 * follow it; the end-to-end tamper test that rewrites the built dist/cli.js
 * fails until it does.
 */
function differsOnlyInNodeShebang(content: Buffer, expectedHash: string): boolean {
  if (content[0] !== 0x23 || content[1] !== 0x21) return false; // '#!'
  const newline = content.indexOf(0x0a);
  if (newline === -1) return false;
  if (!NODE_SHEBANG.test(content.subarray(0, newline).toString('latin1'))) return false;
  return sha256(Buffer.concat([BUILD_SHEBANG, content.subarray(newline)])) === expectedHash;
}

/**
 * Verify package dist/ files against the manifest.
 * If any file hash differs, the package has been tampered with, except for a
 * first line rewritten to run another node (see differsOnlyInNodeShebang).
 */
export function checkPackageIntegrity(
  packageRoot: string,
  manifest: IntegrityManifest,
): IntegrityCheck {
  const distDir = join(packageRoot, 'dist');

  if (!existsSync(distDir)) {
    return { name: 'package_integrity', passed: false, reason: 'dist/ directory missing' };
  }

  // Verify version matches
  const pkgJsonPath = join(packageRoot, 'package.json');
  if (existsSync(pkgJsonPath)) {
    try {
      const pkgJson = JSON.parse(readFileSync(pkgJsonPath, 'utf-8'));
      if (pkgJson.version !== manifest.version) {
        return {
          name: 'package_integrity',
          passed: false,
          reason: `Version mismatch: package.json=${pkgJson.version}, manifest=${manifest.version}`,
        };
      }
    } catch {
      return { name: 'package_integrity', passed: false, reason: 'Failed to read package.json' };
    }
  }

  // Verify file hashes. Missing files short-circuit (a missing file can
  // hide further tamper — operators need to know about it first), but
  // hash mismatches accumulate so multi-file tamper is fully reported.
  const tamperedFiles: string[] = [];
  for (const [relativePath, expectedHash] of Object.entries(manifest.files)) {
    const fullPath = join(distDir, relativePath);
    if (!existsSync(fullPath)) {
      return {
        name: 'package_integrity',
        passed: false,
        reason: `Missing file: dist/${relativePath}`,
      };
    }
    const content = readFileSync(fullPath);
    if (sha256(content) !== expectedHash && !differsOnlyInNodeShebang(content, expectedHash)) {
      tamperedFiles.push(relativePath);
    }
  }

  if (tamperedFiles.length > 0) {
    return {
      name: 'package_integrity',
      passed: false,
      reason: formatTamperedFilesReason(tamperedFiles),
    };
  }

  return { name: 'package_integrity', passed: true };
}

/**
 * Format the multi-file tamper reason. Reports total count + first 5 paths
 * in lexicographic order. Caps total output at 200 chars to defeat attacker
 * log-flooding (an attacker who tampers thousands of files cannot blow up
 * downstream log pipelines by producing megabyte-scale stderr).
 *
 * Default Array.prototype.sort() comparator is locale-independent on
 * strings — compares 16-bit code units — so the displayed order is stable
 * across Node versions and locales.
 */
function formatTamperedFilesReason(tamperedFiles: string[]): string {
  const sorted = [...tamperedFiles].sort();
  const count = sorted.length;
  const first5 = sorted.slice(0, 5);
  const moreSuffix = count > 5 ? `, ...and ${count - 5} more` : '';
  let reason = `${count} files tampered: ${first5.join(', ')}${moreSuffix}`;
  // Hard cap at 200 chars. If we exceed, truncate the file list and append
  // a count-only suffix so the operator still sees the total.
  const HARD_CAP = 200;
  if (reason.length > HARD_CAP) {
    // Drop paths from the end until we fit. Keep at least the count + 1
    // path so the reason remains informative.
    const minPrefix = `${count} files tampered: `;
    const minSuffix = `, ...and ${count - 1} more`;
    const budget = HARD_CAP - minPrefix.length - minSuffix.length;
    if (budget <= 0) {
      reason = `${minPrefix.slice(0, HARD_CAP - 3)}...`.slice(0, HARD_CAP);
    } else {
      const oneTruncated = first5[0].length > budget
        ? first5[0].slice(0, budget - 3) + '...'
        : first5[0];
      reason = `${minPrefix}${oneTruncated}${minSuffix}`.slice(0, HARD_CAP);
    }
  }
  return reason;
}

/**
 * Verify NanoMind GGUF model file hash BEFORE loading.
 * If the model does not exist, the check passes (model is optional).
 * If the model exists but hash differs, return failure (DEGRADE mode).
 */
export function checkModelIntegrity(manifest: IntegrityManifest): IntegrityCheck {
  if (!manifest.modelHash) {
    return { name: 'model_integrity', passed: true, reason: 'No model hash in manifest (model optional)' };
  }

  if (!existsSync(MODELS_DIR)) {
    return { name: 'model_integrity', passed: true, reason: 'No models directory (model optional)' };
  }

  const modelFiles = readdirSync(MODELS_DIR).filter(f => f.endsWith('.gguf'));
  if (modelFiles.length === 0) {
    return { name: 'model_integrity', passed: true, reason: 'No model files found (model optional)' };
  }

  const modelPath = join(MODELS_DIR, modelFiles[0]);
  const actualHash = sha256File(modelPath);
  if (actualHash !== manifest.modelHash) {
    return {
      name: 'model_integrity',
      passed: false,
      reason: `Model hash mismatch: expected ${manifest.modelHash.slice(0, 16)}..., got ${actualHash.slice(0, 16)}...`,
    };
  }

  return { name: 'model_integrity', passed: true };
}

/**
 * Verify rule manifest integrity.
 * If the manifest specifies a rule category count, verify it matches.
 */
export function checkRuleManifest(manifest: IntegrityManifest): IntegrityCheck {
  if (manifest.ruleCategories === undefined) {
    return { name: 'rule_manifest', passed: true, reason: 'No rule category count in manifest' };
  }

  // Count actual rule categories from the scanner rules directory
  // This is a fast check: just count directories in the rules path
  const rulesDir = join(dirname(dirname(__dirname)), 'rules');
  if (!existsSync(rulesDir)) {
    // In dist/ the rules may not exist as a directory, accept the count from manifest
    return { name: 'rule_manifest', passed: true, reason: 'Rules directory not found (packaged mode)' };
  }

  try {
    const categories = readdirSync(rulesDir, { withFileTypes: true })
      .filter(d => d.isDirectory())
      .length;
    if (categories !== manifest.ruleCategories) {
      return {
        name: 'rule_manifest',
        passed: false,
        reason: `Rule category count mismatch: expected ${manifest.ruleCategories}, got ${categories}`,
      };
    }
  } catch {
    return { name: 'rule_manifest', passed: true, reason: 'Could not enumerate rules (non-critical)' };
  }

  return { name: 'rule_manifest', passed: true };
}

/**
 * Verify manifest signature using HMAC-SHA256 (Ed25519 fallback).
 * If no signing key is available, this check is skipped.
 */
export function checkManifestSignature(
  manifest: IntegrityManifest,
  signingKey?: string,
): IntegrityCheck {
  if (!manifest.signature) {
    return { name: 'manifest_signature', passed: true, reason: 'No signature in manifest (unsigned)' };
  }

  if (!signingKey) {
    return { name: 'manifest_signature', passed: true, reason: 'No signing key available (skipped)' };
  }

  const payload = canonicalManifestPayload(manifest);
  const valid = hmacVerify(payload, signingKey, manifest.signature);

  if (!valid) {
    return {
      name: 'manifest_signature',
      passed: false,
      reason: 'Manifest signature verification failed',
    };
  }

  return { name: 'manifest_signature', passed: true };
}

// ============================================================================
// Main Entry Point
// ============================================================================

export interface VerifyOptions {
  /** Package root directory (defaults to resolved from this module) */
  packageRoot?: string;
  /** HMAC signing key for manifest signature verification */
  signingKey?: string;
  /** Path to event chain file (defaults to defaultEventChainPath()) */
  eventChainPath?: string;
  /** Custom manifest (for testing) */
  manifest?: IntegrityManifest;
}

/**
 * Run all startup integrity checks. Must complete in < 5ms for clean installations.
 *
 * Returns:
 *   CLEAN      -- All checks passed
 *   DEGRADE    -- Model integrity failed (heuristic fallback)
 *   QUARANTINE -- Package integrity failed, or the manifest is a symlink and
 *                 the package root is not a source checkout (refuse to output,
 *                 exit code 3)
 */
export function verifyAll(options: VerifyOptions = {}): IntegrityResult {
  const start = performance.now();

  const packageRoot = options.packageRoot ?? resolvePackageRoot();
  const eventChain = new EventChain(options.eventChainPath);
  const checks: IntegrityCheck[] = [];

  // Load manifest
  const manifest = options.manifest ?? loadManifest(packageRoot);

  if (!manifest) {
    // No manifest = development mode or first install. Pass all checks,
    // unless loadManifest rejected a symlink and the package root has no
    // `.git` (the sign of a source checkout resolveBuildStamp uses): the build
    // writes the manifest as a regular file, so in an installed package a
    // symlink there was put in its place after the build.
    // The synchronous call ordering (loadManifest → flag read → flag clear)
    // ensures no race even if another caller is running in the same worker.
    const duration = performance.now() - start;
    const rejectedSymlink = manifestSymlinkRejection;
    manifestSymlinkRejection = null; // capture-and-clear: no stale state
    if (rejectedSymlink && !existsSync(join(packageRoot, '.git'))) {
      checks.push({
        name: 'manifest_load',
        passed: false,
        reason: `Manifest rejected: symlink at ${escapePathForDisplay(rejectedSymlink)}`,
      });
      eventChain.append(
        'quarantine',
        `Status=QUARANTINE, failed=[manifest_load], symlink at ${rejectedSymlink} (${duration.toFixed(2)}ms)`,
      );
      return { status: 'QUARANTINE', checks, durationMs: duration };
    }
    const reason = rejectedSymlink
      ? 'Manifest rejected (symlink) — dev mode'
      : 'No manifest found (dev mode)';
    checks.push({ name: 'manifest_load', passed: true, reason });
    const detail = rejectedSymlink
      ? `Integrity check: manifest rejected (symlink at ${rejectedSymlink}) (${duration.toFixed(2)}ms)`
      : `Integrity check: no manifest, dev mode (${duration.toFixed(2)}ms)`;
    eventChain.append('startup', detail);
    return { status: 'CLEAN', checks, durationMs: duration };
  }

  // Run checks in order of severity (most severe first for early determination)

  // 1. Package/dist integrity (QUARANTINE if failed)
  const pkgCheck = checkPackageIntegrity(packageRoot, manifest);
  checks.push(pkgCheck);

  // 2. Manifest signature
  const sigCheck = checkManifestSignature(manifest, options.signingKey);
  checks.push(sigCheck);

  // 3. Model integrity (DEGRADE if failed)
  const modelCheck = checkModelIntegrity(manifest);
  checks.push(modelCheck);

  // 4. Rule manifest
  const ruleCheck = checkRuleManifest(manifest);
  checks.push(ruleCheck);

  // Determine status
  let status: IntegrityStatus = 'CLEAN';

  // QUARANTINE: package tampered or signature invalid
  if (!pkgCheck.passed || !sigCheck.passed) {
    status = 'QUARANTINE';
  }
  // DEGRADE: model tampered (but package is fine)
  else if (!modelCheck.passed) {
    status = 'DEGRADE';
  }
  // Rule manifest failure is a soft degrade
  else if (!ruleCheck.passed) {
    status = 'DEGRADE';
  }

  const duration = performance.now() - start;

  // Log to event chain
  const eventType = status === 'CLEAN' ? 'check_pass'
    : status === 'DEGRADE' ? 'degraded'
    : 'quarantine';
  const failedChecks = checks.filter(c => !c.passed).map(c => c.name).join(', ');
  const detail = status === 'CLEAN'
    ? `All ${checks.length} checks passed (${duration.toFixed(2)}ms)`
    : `Status=${status}, failed=[${failedChecks}] (${duration.toFixed(2)}ms)`;
  eventChain.append(eventType, detail);

  return { status, checks, durationMs: duration };
}

/**
 * Resolve the package root by walking up from this file to find package.json.
 */
function resolvePackageRoot(): string {
  let dir = __dirname;
  for (let i = 0; i < 10; i++) {
    if (existsSync(join(dir, 'package.json'))) {
      return dir;
    }
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return process.cwd();
}
