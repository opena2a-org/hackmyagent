/**
 * One copy of the NanoMind classifier model for a whole run of the suite.
 *
 * Nearly every scan in the suite runs under a new, empty HOME, and the
 * classifier downloads its three pinned files into $HOME/.nanomind/models
 * when it finds them in none of its folders, so one run of the suite fetched
 * the same model hundreds of times. `fillModelCache` fills one folder, under
 * node_modules/.cache and named by the pinned model revision, and the global
 * setup (model-cache-setup.ts) names it to every test process through
 * NANOMIND_MODEL_DIR, the setting the classifier reads for exactly this.
 *
 * The download is the classifier's own (`TMEClassifier.downloadModel`), with
 * its host allow-list, size and sha256 checks, idle bound and proxy handling.
 * A file is taken as present only at its pinned size and sha256, through the
 * same check the classifier makes on every folder it reads.
 *
 * Two callers at once download once: the fill holds a lock (a directory,
 * created atomically, beside the cache), and the files are fetched into a
 * staging folder and renamed into place, so a reader never meets a file
 * still being written.
 */
import { copyFileSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { dirname, join } from 'node:path';
import { MODEL_FILES, MODEL_REVISION, TMEClassifier } from '../../src/nanomind-core/inference/tme-classifier';

const REPO_ROOT = join(__dirname, '..', '..');

/** The suite's model folder: node_modules/.cache/nanomind-model/<revision>. */
export const MODEL_CACHE_DIR = join(REPO_ROOT, 'node_modules', '.cache', 'nanomind-model', MODEL_REVISION);

type PinnedFile = { sha256: string; bytes: number };

/** The classifier's own check on a model file: its pinned size, then its sha256. */
function isPinnedFile(path: string, file: PinnedFile): boolean {
  return (TMEClassifier as unknown as { isPinnedFile(p: string, f: PinnedFile): boolean }).isPinnedFile(path, file);
}

/** True when `dir` holds every model file at its pinned size and sha256. */
export function modelCacheComplete(dir: string): boolean {
  return MODEL_FILES.every(f => isPinnedFile(join(dir, f.name), f));
}

export interface FillOptions {
  /** How long to wait for a fill another caller holds the lock for. */
  lockWaitMs?: number;
  /** Passed to the classifier's download. */
  idleTimeoutMs?: number;
}

export interface FillResult {
  /** Every file is in the folder at its pinned size and sha256. */
  ok: boolean;
  /** This call fetched files. */
  downloaded: boolean;
  /** Why `ok` is false. */
  reason?: string;
}

/** A lock older than this is taken to be left by a fill that never finished. */
const STALE_LOCK_MS = 30 * 60_000;

function lockIsStale(lock: string): boolean {
  try {
    if (Date.now() - statSync(lock).mtimeMs > STALE_LOCK_MS) return true;
    const pid = Number(readFileSync(join(lock, 'pid'), 'utf8'));
    if (!Number.isInteger(pid) || pid <= 0) return false;
    try {
      // Signal 0 sends nothing: it only asks whether the process exists.
      process.kill(pid, 0);
      return false;
    } catch (err: unknown) {
      return (err as NodeJS.ErrnoException).code === 'ESRCH';
    }
  } catch {
    // No pid written yet: the holder has only just taken the lock.
    return false;
  }
}

async function acquireLock(lock: string, waitMs: number): Promise<boolean> {
  const deadline = Date.now() + waitMs;
  for (;;) {
    try {
      mkdirSync(lock);
      writeFileSync(join(lock, 'pid'), String(process.pid));
      return true;
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err;
    }
    if (lockIsStale(lock)) {
      rmSync(lock, { recursive: true, force: true });
      continue;
    }
    if (Date.now() >= deadline) return false;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
}

/**
 * Makes `dir` hold the three pinned model files. Opens no connection when
 * they are already there at their pins; otherwise fetches only the files
 * that are missing or fail their pin.
 */
export async function fillModelCache(dir: string = MODEL_CACHE_DIR, options: FillOptions = {}): Promise<FillResult> {
  if (modelCacheComplete(dir)) return { ok: true, downloaded: false };

  mkdirSync(dirname(dir), { recursive: true });
  const lock = `${dir}.lock`;
  let held: boolean;
  try {
    held = await acquireLock(lock, options.lockWaitMs ?? 5 * 60_000);
  } catch (err: unknown) {
    return { ok: false, downloaded: false, reason: `cannot take the lock ${lock}: ${(err as Error).message}` };
  }
  if (!held) {
    const ok = modelCacheComplete(dir);
    return ok ? { ok, downloaded: false } : { ok, downloaded: false, reason: `another fill still holds ${lock}` };
  }

  const staging = `${dir}.partial-${process.pid}-${randomBytes(4).toString('hex')}`;
  try {
    // Filled while this caller waited for the lock.
    if (modelCacheComplete(dir)) return { ok: true, downloaded: false };
    mkdirSync(staging, { recursive: true });
    // A file already in place at its pin is not fetched again.
    for (const f of MODEL_FILES) {
      const path = join(dir, f.name);
      if (isPinnedFile(path, f)) copyFileSync(path, join(staging, f.name));
    }
    const fetched = await TMEClassifier.downloadModel(staging, { idleTimeoutMs: options.idleTimeoutMs });
    if (!fetched) return { ok: false, downloaded: false, reason: 'the download failed (the line above says why)' };
    mkdirSync(dir, { recursive: true });
    for (const f of MODEL_FILES) renameSync(join(staging, f.name), join(dir, f.name));
    const ok = modelCacheComplete(dir);
    return ok ? { ok, downloaded: true } : { ok, downloaded: true, reason: 'a file failed its pin after it was moved into place' };
  } catch (err: unknown) {
    return { ok: false, downloaded: false, reason: (err as Error).message };
  } finally {
    rmSync(staging, { recursive: true, force: true });
    rmSync(lock, { recursive: true, force: true });
  }
}
