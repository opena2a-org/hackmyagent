/**
 * TME Classifier -- Local inference using the trained Mamba model
 *
 * Loads the trained NanoMind TME model weights and tokenizer directly.
 * No daemon needed. Sub-millisecond inference on any CPU.
 *
 * This replaces the daemon call for intent classification in the
 * Semantic Compiler. The daemon is still used for SCAN intents
 * that need the full LLM (explanation, version delta, etc).
 *
 * Security: model file integrity verified before loading.
 */

import { AsyncLocalStorage } from 'node:async_hooks';
import { readFileSync, existsSync, mkdirSync, createWriteStream, unlinkSync, createReadStream, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { createHash } from 'node:crypto';
import { homedir } from 'node:os';
import https from 'node:https';
import type { IncomingMessage } from 'node:http';
import { escapeForDisplay } from '../../ui/display-safe';
import { modelProxyNotice, proxiedRequestOptions, resolveModelProxy } from './model-proxy';
import { loadOnnxRuntime, onnxRuntimeLoadsQuietly } from './onnx-runtime';

// Pinned to the model repository commit the sha256 values below were taken
// from. A branch URL follows every later commit to that repository, so a new
// upload would fail the integrity check on every install and leave scans on
// vocabulary scoring. Moving to a new model changes the commit and the hashes
// together.
const HF_REVISION = '5b0b37cddeff5ae535a25a06d8a6a555016b33b2';
const HF_BASE = `https://huggingface.co/opena2a/nanomind-security-classifier/resolve/${HF_REVISION}`;
/**
 * The model repository commit the files are pinned to. A cache of the model
 * kept outside HOME (see NANOMIND_MODEL_DIR) is named by it, so a new model
 * is filled into a folder of its own.
 */
export const MODEL_REVISION = HF_REVISION;
// `bytes` is each file's size at that commit. The notice printed before a
// download states the sum of the files it is about to fetch, and a download
// is checked against it the same way it is checked against the hash.
//
// Exported, and frozen, so the tests and test fixtures that stand in for a
// cached model read these values instead of keeping copies that a new model
// would leave behind.
export const MODEL_FILES: ReadonlyArray<Readonly<{ name: string; sha256: string; bytes: number }>> = Object.freeze([
  { name: 'tokenizer.json', sha256: '5ace7e6441505cf24dfb84d10b237c66edccaece075b3c5b0736c007d65355ce', bytes: 168_639 },
  { name: 'nanomind-tme.onnx', sha256: '1c9c6db00385e0e871ee6d2508d90a3210eddd4abf45365151fb859d8abab9eb', bytes: 142_990 },
  { name: 'nanomind-tme.onnx.data', sha256: '1367c0d3086b8d5c698dc37ae309c3afdb41ffa4d35ecac9b8f1882ffeb1d018', bytes: 8_380_416 },
].map(f => Object.freeze(f)));
const DOWNLOAD_DIR = join(homedir(), '.nanomind', 'models');

/**
 * The name the ONNX graph gives its external weights file. The graph names
 * it, so a session created from the graph's bytes is handed the weights
 * under this name.
 */
const ONNX_DATA_FILE = 'nanomind-tme.onnx.data';

/** The `MODEL_FILES` entry for `name`. */
function pinnedModelFile(name: string): Readonly<{ name: string; sha256: string; bytes: number }> {
  const file = MODEL_FILES.find(f => f.name === name);
  if (!file) throw new Error(`no pinned model file named ${name}`);
  return file;
}

/**
 * How long a model download may receive nothing, connecting included, before
 * it is abandoned and the scan continues without the classifier.
 *
 * There was no bound. A connection that was accepted and then went silent held
 * `secure` open indefinitely: the report was never written, and whatever was
 * waiting on the scan (a CI step, a spawn budget) killed it with empty output.
 * Every scan under a HOME with no model cache downloads, so a test suite that
 * gives each spawned scan a fresh HOME runs many of these at once and fails
 * intermittently whenever one stalls (#542).
 *
 * An idle bound, not a total one: a slow link that keeps delivering bytes
 * still completes the download; only a silent one is given up on.
 */
const DOWNLOAD_IDLE_TIMEOUT_MS = 10_000;

/**
 * The hosts a model download may reach: the model repository on
 * huggingface.co, and Hugging Face's content CDN under huggingface.co or
 * hf.co, where the large files redirect (the CDN host itself varies by
 * region). A redirect to any other host is refused, so the notice printed
 * before the download names every host the download can contact.
 */
const MODEL_HOSTS_FOR_NOTICE = "huggingface.co and Hugging Face's content CDN";
/** Each name `isAllowedModelHost` accepts is one of these or a name under one. */
const MODEL_DOMAINS = ['huggingface.co', 'hf.co'] as const;
const MAX_MODEL_REDIRECTS = 5;

export function isAllowedModelHost(url: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'https:') return false;
  const host = parsed.hostname.toLowerCase();
  return host === 'huggingface.co' || host.endsWith('.huggingface.co') || host.endsWith('.hf.co');
}

/**
 * The identity of `path` (device, inode, size, modification and change
 * times) when it is a file of exactly `bytes` bytes, or null. A model file is
 * trusted as cached only at its pinned size and then its pinned sha256 (see
 * `isPinnedFile`): a write cut off part-way, for example by a process killed
 * mid-download, leaves a shorter file behind. Rewriting or replacing the file
 * changes its identity, so a hash recorded against it is not reused.
 */
function pinnedSizeIdentity(path: string, bytes: number): string | null {
  try {
    const stat = statSync(path, { bigint: true });
    if (!stat.isFile() || stat.size !== BigInt(bytes)) return null;
    return `${stat.dev}:${stat.ino}:${stat.size}:${stat.mtimeNs}:${stat.ctimeNs}`;
  } catch {
    return null;
  }
}

/**
 * The sha256 `isPinnedFile` computed for each model file in this process, by
 * path, with the identity the file had when it was read. Every
 * `new TMEClassifier()` that finds a cache checks every file, and the
 * download checks them again, so without this each construction read and
 * hashed about 8.7 MB.
 */
const hashedModelFiles = new Map<string, { identity: string; sha256: string }>();

/** Decimal units: 1 MB is 1,000,000 bytes. */
function formatModelBytes(bytes: number): string {
  if (bytes >= 1_000_000) return `${(bytes / 1_000_000).toFixed(1)} MB`;
  if (bytes >= 1_000) return `${Math.round(bytes / 1_000)} kB`;
  return `${bytes} bytes`;
}

export interface ModelDownloadOptions {
  /**
   * The flag, registered on the command that triggers the download, that
   * skips it (for example `--static-only` on `secure`). The notice names it.
   * Omitted when the command registers no such flag, so the notice never
   * names a flag the command would reject.
   */
  optOut?: string;
  /**
   * How long a connection may receive nothing before the download is
   * abandoned. Defaults to `DOWNLOAD_IDLE_TIMEOUT_MS`.
   */
  idleTimeoutMs?: number;
}

/** `downloadModel` options that only the classifier itself sets. */
interface DownloadModelOptions extends ModelDownloadOptions {
  /**
   * Whether the classifier keeps a tokenizer that passed its pinned check,
   * and so scores by vocabulary when the download fails. The failure line
   * says which of the two the scan is left with. Omitted, the target
   * directory decides: a pinned `tokenizer.json` there is what a classifier
   * over that directory would keep.
   */
  vocabularyFallback?: boolean;
}

const CLASSES = [
  'exfiltration', 'injection', 'privilege_escalation', 'persistence',
  'credential_abuse', 'lateral_movement', 'social_engineering',
  'policy_violation', 'benign', 'steganography',
];

/** The part of an onnxruntime `InferenceSession` this module releases. */
interface ReleasableSession {
  release(): unknown;
}

/**
 * ONNX sessions this module created and has not released yet (#770).
 *
 * Nothing used to release the session. The CLI sets `process.exitCode` and
 * returns, so the session, and the thread pool it owns, was still alive while
 * the process tore down its native state. `scan-soul --deep` was recorded
 * ending in that window with `recursive_mutex lock failed: Invalid argument`
 * from the C++ runtime and exit 134, after a complete report. The cause of that
 * abort is not established. What this removes is the open session at teardown,
 * the one part of it that HackMyAgent owns.
 *
 * The `exit` event fires on both ways a command ends, natural teardown after
 * `process.exitCode` and `process.exit()`, and it fires before the runtime is
 * torn down, so one listener covers every command on both. It does not fire
 * when a signal or a fatal error ends the process.
 *
 * The listener must be synchronous, and `release()` is: onnxruntime-node
 * disposes the native session before the first `await` inside its `release()`,
 * so the work is done when the call returns, not when its promise settles.
 */
const openOnnxSessions = new Set<ReleasableSession>();
let releaseOnExitInstalled = false;

function releaseOpenOnnxSessions(): void {
  for (const session of [...openOnnxSessions]) {
    openOnnxSessions.delete(session);
    try {
      // Not awaited, because an `exit` listener cannot wait. The catch only
      // keeps a failed release from becoming an unhandled rejection.
      Promise.resolve(session.release()).catch(() => {});
    } catch {
      // A release that throws is not retried; the process is ending anyway.
    }
  }
}

function trackOnnxSession(session: ReleasableSession): void {
  openOnnxSessions.add(session);
  if (!releaseOnExitInstalled) {
    releaseOnExitInstalled = true;
    process.once('exit', releaseOpenOnnxSessions);
  }
}

export interface TMEClassification {
  intentClass: 'benign' | 'suspicious' | 'malicious';
  attackClass: string;
  confidence: number;
  topClasses: Array<{ class: string; score: number }>;
}

/**
 * The answer when no tokenizer that passes its pinned check is loaded: the
 * text was not read, by the model or by vocabulary scoring. It carries no
 * intent class and no confidence, so no caller can take it for a verdict. It
 * used to be `benign` at 0.5 confidence, the shape of a verdict, and the
 * compiler reported it as the classifier's.
 */
export interface TMEInferenceUnavailable {
  inferenceUnavailable: true;
}

/** What `classify` and `classifyAsync` answer: a verdict, or that there is none. */
export type TMEAnswer = TMEClassification | TMEInferenceUnavailable;

/** True when `answer` says the text was not classified. */
export function isInferenceUnavailable(answer: TMEAnswer): answer is TMEInferenceUnavailable {
  return 'inferenceUnavailable' in answer;
}

/** Open while `watchForModelFallback` runs; `classifyAsync` writes to it. */
const fallbackWatch = new AsyncLocalStorage<{ fellBack: boolean }>();

/**
 * Run `work` and say whether a `classifyAsync` call inside it was answered
 * without the model: by vocabulary scoring, or by the answer given when no
 * tokenizer is loaded (`TMEInferenceUnavailable`). A vocabulary score has the
 * shape of the model's verdict, so a caller that names the model as the
 * source of a verdict asks here first.
 * Two scans in one process each see their own calls.
 */
export async function watchForModelFallback<T>(work: () => Promise<T>): Promise<{ value: T; fellBack: boolean }> {
  const watch = { fellBack: false };
  const value = await fallbackWatch.run(watch, work);
  return { value, fellBack: watch.fellBack };
}

/** Called by `classifyAsync` for every answer the model did not give. */
function noteModelFallback(): void {
  const watch = fallbackWatch.getStore();
  if (watch) watch.fellBack = true;
}

/**
 * Lightweight TME classifier that runs inference using the trained model.
 *
 * For the MLP/TME bootstrap model, inference is a simple forward pass:
 * tokenize → embed → pool → classify. No GPU or daemon needed.
 */
export class TMEClassifier {
  private vocab: Record<string, number> = {};
  private loaded = false;
  private modelPath: string;
  private tokenizerPath: string;
  private onnxSession: any = null;
  private useOnnx = false;
  private needsDownload = false;
  private downloadPromise: Promise<boolean> | null = null;
  private downloadOptions: ModelDownloadOptions = {};

  constructor(modelDir?: string) {
    // Look for model in standard locations (ordered by preference). The
    // working directory is not one of them: a scan is often run from the root
    // of the tree it scans, and that tree must not supply the classifier.
    //
    // NANOMIND_MODEL_DIR names a folder the person who runs the scan has
    // placed the model in: a machine with no network, or a test suite that
    // fetches the model once for all of its scans. It is checked like every
    // other folder here, each file at its pinned size and sha256, and a value
    // that is empty, names no folder or names one whose files fail the check
    // leaves the download to happen as it would without it.
    const home = homedir();
    const locations = [
      modelDir,
      process.env.NANOMIND_MODEL_DIR,
      join(__dirname, '..', '..', '..', 'models'),
      join(home, '.nanomind', 'models'),
      join(home, '.opena2a', 'nanomind', 'models'),
      // Development: nanomind training repo (monorepo sibling, newest first)
      join(__dirname, '..', '..', '..', '..', 'nanomind', 'training', 'models-tme-v4'),
      join(__dirname, '..', '..', '..', '..', 'nanomind', 'training', 'models-tme-v3'),
      join(__dirname, '..', '..', '..', '..', 'nanomind', 'training', 'models-tme-v2'),
      join(__dirname, '..', '..', '..', '..', 'nanomind', 'training', 'models-tme'),
      join(__dirname, '..', '..', '..', '..', 'nanomind', 'training', 'models'),
    ].filter(Boolean) as string[];

    this.modelPath = '';
    this.tokenizerPath = '';

    for (const dir of locations) {
      const tokenizer = join(dir, 'tokenizer.json');
      if (existsSync(tokenizer)) {
        this.tokenizerPath = tokenizer;
        // Prefer ONNX model for real neural inference
        const onnx = join(dir, 'nanomind-tme.onnx');
        const tme = join(dir, 'nanomind-tme-classifier.npz');
        const mlp = join(dir, 'nanomind-sft-classifier.npz');
        if (existsSync(onnx)) {
          this.modelPath = onnx;
          this.useOnnx = true;
        } else {
          this.modelPath = existsSync(tme) ? tme : existsSync(mlp) ? mlp : '';
        }
        break;
      }
    }

    // Auto-download if: no model found, no ONNX, or cached model is outdated
    if (!this.tokenizerPath) {
      this.needsDownload = true;
    } else if (!this.useOnnx) {
      this.needsDownload = true;
    } else {
      // Every file is loaded only at its pinned size and sha256. A pinned
      // tokenizer used to vouch for the files beside it, so a directory that
      // held it could supply any weights of the pinned sizes; a stale, short
      // or altered file is fetched again instead.
      const modelDir = dirname(this.tokenizerPath);
      if (!MODEL_FILES.every(f => TMEClassifier.isPinnedFile(join(modelDir, f.name), f))) {
        this.needsDownload = true;
      }
    }

    // A directory that needs a download supplies nothing that is not pinned.
    // The download can fail, and the synchronous `classify()` runs none, so
    // this is not left to the download: the path to the weights is cleared
    // here, and the path to the tokenizer is kept, for vocabulary scoring,
    // only when that file is itself pinned. A verified download points both
    // paths at `DOWNLOAD_DIR` (see `ensureModel`).
    if (this.needsDownload && this.tokenizerPath) {
      const tokenizerPinned = MODEL_FILES.some(
        f => f.name === 'tokenizer.json' && TMEClassifier.isPinnedFile(this.tokenizerPath, f),
      );
      if (!tokenizerPinned) this.tokenizerPath = '';
      this.modelPath = '';
      this.useOnnx = false;
    }
  }

  /**
   * True when `path` holds `file` as pinned: its size first, so a short file
   * is never read, then its sha256. A file that cannot be read is not pinned.
   * The file is hashed once per process for as long as its identity is
   * unchanged (see `hashedModelFiles`).
   */
  private static isPinnedFile(path: string, file: { sha256: string; bytes: number }): boolean {
    const identity = pinnedSizeIdentity(path, file.bytes);
    if (identity === null) return false;
    const known = hashedModelFiles.get(path);
    if (known?.identity === identity) return known.sha256 === file.sha256;
    try {
      const sha256 = TMEClassifier.hashFileSync(path);
      hashedModelFiles.set(path, { identity, sha256 });
      return sha256 === file.sha256;
    } catch {
      return false;
    }
  }

  /**
   * Download a single file from Hugging Face, following redirects only to
   * the hosts `isAllowedModelHost` accepts. Each request, redirects included,
   * goes through the proxy HTTPS_PROXY, HTTP_PROXY and NO_PROXY choose for
   * its host (see model-proxy.ts).
   * Uses only Node.js built-ins (https, fs, crypto).
   *
   * `timeout` is a socket idle bound armed before the socket connects, so it
   * covers a connect, a TLS handshake or a response body that goes silent.
   * Node only announces it; ending the request is this function's job, and the
   * response's own `error` is what settles a body cut off part-way.
   */
  private static downloadFile(url: string, destPath: string, idleTimeoutMs: number): Promise<void> {
    return new Promise((resolve, reject) => {
      const follow = (targetUrl: string, redirects: number) => {
        if (!isAllowedModelHost(targetUrl)) {
          let host = 'an unparseable URL';
          try { host = new URL(targetUrl).host; } catch { /* keep the placeholder */ }
          reject(new Error(`refused a request to ${host}, which is outside huggingface.co, *.huggingface.co and *.hf.co`));
          return;
        }
        const route = resolveModelProxy(targetUrl);
        if (route.kind === 'unusable') {
          reject(new Error(`${route.variable} is set but ${route.reason}, so no request was made`));
          return;
        }
        const onResponse = (response: IncomingMessage) => {
          if (response.statusCode && response.statusCode >= 300 && response.statusCode < 400) {
            const location = response.headers.location;
            response.resume();
            if (!location) {
              reject(new Error('Redirect with no location header'));
              return;
            }
            if (redirects >= MAX_MODEL_REDIRECTS) {
              reject(new Error(`more than ${MAX_MODEL_REDIRECTS} redirects`));
              return;
            }
            // Relative redirects resolve against the request URL
            let resolved: string;
            try {
              resolved = new URL(location, targetUrl).href;
            } catch {
              reject(new Error('Redirect with an unparseable location header'));
              return;
            }
            follow(resolved, redirects + 1);
            return;
          }
          if (response.statusCode !== 200) {
            response.resume();
            // The host, not the URL: a CDN URL carries a signed query string.
            reject(new Error(`HTTP ${response.statusCode} from ${new URL(targetUrl).host}`));
            return;
          }
          const file = createWriteStream(destPath);
          response.on('error', (err) => { file.destroy(); reject(err); });
          response.pipe(file);
          file.on('finish', () => { file.close(); resolve(); });
          file.on('error', (err) => { file.close(); reject(err); });
        };
        // The idle bound applies on both routes; through a proxy it covers the
        // tunnel request as well as the connection inside the tunnel.
        const options: https.RequestOptions = route.kind === 'direct'
          ? { timeout: idleTimeoutMs }
          : proxiedRequestOptions(route.proxy, targetUrl, idleTimeoutMs);
        const req = https.get(targetUrl, options, onResponse);
        req.on('timeout', () => {
          req.destroy(new Error(`no data received for ${idleTimeoutMs / 1000}s`));
        });
        req.on('error', reject);
      };
      follow(url, 0);
    });
  }

  /** SHA-256 of a model file, read in one go. */
  private static hashFileSync(filePath: string): string {
    return TMEClassifier.hashFileBytes(filePath, readFileSync(filePath));
  }

  /**
   * SHA-256 of `bytes`, which were read from the model file at `filePath`.
   * Every pin check on model bytes goes through here, so a test that stands
   * in for a cached model answers for it in one place.
   */
  private static hashFileBytes(_filePath: string, bytes: Uint8Array): string {
    return createHash('sha256').update(bytes).digest('hex');
  }

  /**
   * The bytes at `path` when they are `file` as pinned, its size and then its
   * sha256, or null. The caller parses these bytes and does not open the path
   * again, so a file changed on disk after this check is not what is parsed.
   * Unlike `isPinnedFile`, nothing here is remembered between calls: the
   * check is on the bytes about to be parsed, not on an earlier read.
   */
  private static readPinnedFile(path: string, file: { sha256: string; bytes: number }): Buffer | null {
    // The size first, so a file of another size is never read whole.
    if (pinnedSizeIdentity(path, file.bytes) === null) return null;
    let bytes: Buffer;
    try {
      bytes = readFileSync(path);
    } catch {
      return null;
    }
    if (bytes.length !== file.bytes) return null;
    return TMEClassifier.hashFileBytes(path, bytes) === file.sha256 ? bytes : null;
  }

  /**
   * Compute SHA-256 hash of a file using streaming.
   */
  private static computeHash(filePath: string): Promise<string> {
    return new Promise((resolve, reject) => {
      const hash = createHash('sha256');
      const stream = createReadStream(filePath);
      stream.on('data', (chunk) => hash.update(chunk));
      stream.on('end', () => resolve(hash.digest('hex')));
      stream.on('error', reject);
    });
  }

  /**
   * Download the NanoMind TME model files from Hugging Face.
   * Verifies the size and SHA-256 of each file. Cleans up on failure.
   * Returns true if download succeeded, false otherwise.
   *
   * The disclosure lives here, where the network request is made, and is
   * written to stderr in every output mode: a `--json` or `--ci` run is
   * exactly the run where a download nobody was told about goes unnoticed.
   * Before the first request it says what is fetched, from which hosts, how
   * many bytes, into which directory, through which proxy (host:port and the
   * variable it came from, and the NO_PROXY variable when that sends some of
   * the hosts direct), that it happens once per cache, and the flag that
   * skips it; then one line reports the outcome. Nothing is written when
   * every file is already in the cache at its pinned size and sha256, because
   * no request is made. A cached file of the pinned size whose sha256 differs
   * is fetched again. The classifier does not load it whether or not that
   * fetch succeeds: the constructor keeps no path to a file that fails the
   * check.
   *
   * A connection that goes silent for `options.idleTimeoutMs` fails the
   * download, and the caller continues without the classifier (see
   * `DOWNLOAD_IDLE_TIMEOUT_MS`). The failure line says whether the scan has
   * vocabulary scoring instead, which takes a tokenizer that passed its
   * pinned check.
   */
  static async downloadModel(targetDir?: string, options: DownloadModelOptions = {}): Promise<boolean> {
    const dir = targetDir ?? DOWNLOAD_DIR;
    const idleTimeoutMs = options.idleTimeoutMs ?? DOWNLOAD_IDLE_TIMEOUT_MS;
    const toFetch = MODEL_FILES.filter(f => !TMEClassifier.isPinnedFile(join(dir, f.name), f));
    if (toFetch.length === 0) return true;

    const say = (line: string) => { process.stderr.write(`${line}\n`); };
    const size = formatModelBytes(toFetch.reduce((sum, f) => sum + f.bytes, 0));
    // Without a tokenizer `classify()` scores nothing: it answers that
    // inference is unavailable, so the line does not promise vocabulary
    // scoring then. Either way the line ends with what a machine that cannot
    // reach the hosts does: the file that failed is removed and a file that
    // arrived whole before it stays, so the next scan asks again for what is
    // missing, and a folder named in NANOMIND_MODEL_DIR that holds the files
    // is read with no request.
    const vocabulary = options.vocabularyFallback ?? !toFetch.some(f => f.name === 'tokenizer.json');
    const offline =
      ' The next scan tries the download again. On a machine with no network, place ' +
      `${MODEL_FILES.map(f => f.name).join(', ')} in a folder and set NANOMIND_MODEL_DIR to it: ` +
      'a scan loads them from there and makes no request.';
    const fallback = (vocabulary
      ? 'The classifier did not run; this scan uses vocabulary scoring and its results can differ.'
      : 'The classifier did not run, and no tokenizer that passes its pinned check is cached, ' +
        'so this scan has no vocabulary scoring either and its results can differ. ' +
        'A file whose intent nothing classified reads unknown on the Artifacts line, not benign. ' +
        'When no file was classified, check --json on a local path carries nanomindUsed: false; ' +
        'for every target, and for secure --json, modelRuleDisagreement.modelVersion is null.') + offline;
    // host:port and the variable's name only: a proxy URL can carry a password.
    // The route is stated for every host a redirect can reach, not only for
    // huggingface.co, because NO_PROXY can send some of them direct.
    const route = modelProxyNotice(MODEL_DOMAINS);
    const via = route
      ? `, through the proxy ${escapeForDisplay(route.proxy.display)} set in ${route.proxy.variable}` +
        (route.noProxyVariable ? ` for the hosts ${route.noProxyVariable} does not cover` : '')
      : '';
    say(
      `NanoMind: downloading the classifier model (${toFetch.length} file(s), ${size}) from ` +
      `${MODEL_HOSTS_FOR_NOTICE} into ${escapeForDisplay(dir)}${via}.`,
    );
    say(
      '  This happens once per cache; later runs use the cached copy.' +
      (options.optOut ? ` To skip it, run this command with ${escapeForDisplay(options.optOut)}.` : ''),
    );

    try {
      mkdirSync(dir, { recursive: true });
    } catch (err: any) {
      say(`NanoMind: model download failed: cannot create ${escapeForDisplay(dir)} (${escapeForDisplay(String(err?.code ?? err?.message ?? 'unknown error'))}). ${fallback}`);
      return false;
    }

    for (const file of toFetch) {
      const dest = join(dir, file.name);
      const url = `${HF_BASE}/${file.name}`;
      let problem: string | null = null;
      try {
        await TMEClassifier.downloadFile(url, dest, idleTimeoutMs);
        const received = statSync(dest).size;
        if (received !== file.bytes) {
          problem = `received ${received} bytes, expected ${file.bytes}`;
        } else if ((await TMEClassifier.computeHash(dest)) !== file.sha256) {
          problem = 'sha256 does not match the pinned value';
        }
      } catch (err: any) {
        problem = String(err?.message ?? 'unknown error');
      }
      if (problem !== null) {
        try { unlinkSync(dest); } catch { /* ignore */ }
        say(`NanoMind: model download failed: ${escapeForDisplay(file.name)}: ${escapeForDisplay(problem)}. ${fallback}`);
        return false;
      }
    }

    say(`NanoMind: model downloaded and verified (${size}).`);
    return true;
  }

  /**
   * Ensure the model is available. Downloads from Hugging Face if needed.
   * Call this from async contexts before classifyAsync().
   */
  async ensureModel(options: ModelDownloadOptions = {}): Promise<void> {
    this.downloadOptions = options;
    if (!this.needsDownload) return;
    if (this.downloadPromise) {
      await this.downloadPromise;
      return;
    }

    // The constructor keeps a tokenizer path, when a download is needed, only
    // for a tokenizer that passed its pinned check.
    this.downloadPromise = TMEClassifier.downloadModel(undefined, {
      ...options,
      vocabularyFallback: this.tokenizerPath !== '',
    });
    const ok = await this.downloadPromise;
    this.downloadPromise = null;

    if (ok) {
      // Point paths to the freshly downloaded model
      this.tokenizerPath = join(DOWNLOAD_DIR, 'tokenizer.json');
      this.modelPath = join(DOWNLOAD_DIR, 'nanomind-tme.onnx');
      this.useOnnx = true;
      this.needsDownload = false;
      this.loaded = false; // Force re-load with new paths
    } else {
      // Download failed; downloadModel has said so, and what the scan uses
      // instead: vocabulary scoring over a pinned tokenizer, or nothing.
      this.needsDownload = false;
    }
  }

  private onnxReady = false;
  private onnxLoading: Promise<void> | null = null;

  /**
   * Load the tokenizer. Kicks off async ONNX model load if available.
   */
  load(): boolean {
    if (this.loaded) return true;
    if (!this.tokenizerPath) return false;

    try {
      // The tokenizer passed its pinned check when it was found, but it is
      // parsed from a read made now, so the read is checked again. One that
      // fails the check is dropped with the weights beside it: they came
      // from the same directory.
      const tokenizer = TMEClassifier.readPinnedFile(this.tokenizerPath, pinnedModelFile('tokenizer.json'));
      if (tokenizer === null) {
        this.tokenizerPath = '';
        this.modelPath = '';
        this.useOnnx = false;
        return false;
      }
      this.vocab = JSON.parse(tokenizer.toString('utf-8'));

      // Start async ONNX load (non-blocking, classify falls back to vocab until ready)
      if (this.useOnnx && this.modelPath) {
        this.onnxLoading = this.loadOnnx();
      }

      this.loaded = true;
      return true;
    } catch {
      return false;
    }
  }

  /**
   * ERROR. Not the onnxruntime default, which is WARNING.
   *
   * onnxruntime's logger is NATIVE: it writes to stderr itself, in ANSI
   * colour, and neither `NO_COLOR` nor anything in HackMyAgent's rendering
   * layer is between it and the terminal. On Linux, creating a session makes
   * it enumerate PCI devices, and on a host whose `/sys/devices` topology it
   * cannot parse — every `ubuntu-latest` GitHub runner, whose paths look like
   * `/sys/devices/LNXSYSTM:00/LNXSYBUS:00/ACPI0004:00/MSFT1000:00/…` — it
   * emits:
   *
   *   ESC[0;93m… [W:onnxruntime:onnxruntime-node, device_discovery.cc:133
   *   GetPciBusId] Skipping pci_bus_id for PCI path at "…"ESC[m
   *
   * Two raw ESC bytes, spliced into the middle of a security report, about a
   * condition that is not the user's problem and that they cannot act on.
   *
   * It surfaced as six failures in `report-render-safety.test.ts` on
   * `ubuntu-latest` — that suite reads the CLI's stdout AND stderr and refuses
   * any raw control byte, which is correct and stays exactly as strict. Every
   * one of the nine warning lines in that run carried exactly two control
   * bytes, both ESC, which is the `expected 2 to be +0` those failures
   * reported. macOS emits none of them, which is why 226 files were green on
   * every developer machine here.
   *
   * Set on BOTH the environment and the session: which of the two governs
   * device discovery is not documented, and the second one is free.
   */
  private static readonly ORT_SEVERITY_ERROR = 3;

  private async loadOnnx(): Promise<void> {
    try {
      // The session is created from bytes read and checked here, never from
      // a path. Created from a path, the runtime opens the graph again after
      // the check, and opens the weights file beside it by itself, so a file
      // changed in between was parsed unchecked. The weights are handed over
      // as bytes under the name the graph gives them, and the runtime then
      // opens no file for them: the session loads with the file deleted.
      const graph = TMEClassifier.readPinnedFile(this.modelPath, pinnedModelFile('nanomind-tme.onnx'));
      const weights = graph === null
        ? null
        : TMEClassifier.readPinnedFile(join(dirname(this.modelPath), ONNX_DATA_FILE), pinnedModelFile(ONNX_DATA_FILE));
      if (graph === null || weights === null) {
        this.useOnnx = false;
        return;
      }
      // `env.logLevel` and `logSeverityLevel` below do not reach the cpuid
      // warning: onnxruntime prints `onnxruntime cpuid_info warning: Unknown
      // CPU vendor` to stderr while its library loads, before either applies,
      // on Linux arm64 under Apple silicon virtualization. Where loading the
      // library prints anything, it is not loaded here; see
      // `onnxRuntimeLoadsQuietly`.
      if (!onnxRuntimeLoadsQuietly()) {
        this.useOnnx = false;
        return;
      }
      const ort = loadOnnxRuntime();
      // Before `create`, because that is what triggers the enumeration — and
      // in its OWN try, because the catch below disables neural inference for
      // the whole run. `env.logLevel` is a plain settable property today; if a
      // future onnxruntime makes it getter-only, this assignment throws under
      // strict mode, and without this boundary that would quietly drop every
      // scan back to vocabulary scoring to silence a log line. A noisy logger
      // is worth less than the classifier.
      try {
        if (ort.env) ort.env.logLevel = 'error';
      } catch {
        // Severity stays at the onnxruntime default; the session option below
        // is the other half and is set independently.
      }
      this.onnxSession = await ort.InferenceSession.create(graph, {
        logSeverityLevel: TMEClassifier.ORT_SEVERITY_ERROR,
        externalData: [{ path: ONNX_DATA_FILE, data: weights }],
      });
      trackOnnxSession(this.onnxSession);
      this.onnxReady = true;
    } catch {
      this.useOnnx = false;
    }
  }

  /** Wait for model download (if needed) and ONNX to be ready */
  async ensureReady(): Promise<void> {
    if (this.needsDownload) await this.ensureModel(this.downloadOptions);
    if (this.onnxLoading) await this.onnxLoading;
  }

  /**
   * Classify text using vocabulary-based scoring.
   *
   * This is a lightweight approximation of the trained model's behavior.
   * The model learned that certain token patterns strongly predict each class.
   * We replicate this by scoring token overlap with class-indicative vocabulary.
   *
   * For full neural inference, use the Python TME model via the daemon.
   */
  classify(text: string): TMEAnswer {
    if (!this.load()) {
      return { inferenceUnavailable: true };
    }

    const tokens = this.tokenize(text);

    // Sync classify always uses vocabulary scoring.
    // For ONNX neural inference, use classifyAsync() from async contexts.
    const { raw, normalized } = this.score(tokens);

    // Use raw scores for intent (normalization dilutes multi-category attacks)
    const rawSorted = CLASSES.map((cls, i) => ({ class: cls, score: raw[i] }))
      .sort((a, b) => b.score - a.score);
    const topRaw = rawSorted[0];

    // Use normalized for display
    const normSorted = CLASSES.map((cls, i) => ({ class: cls, score: normalized[i] }))
      .sort((a, b) => b.score - a.score);

    let intentClass: TMEClassification['intentClass'] = 'benign';
    if (topRaw.class !== 'benign' && topRaw.score > 0.4) {
      intentClass = topRaw.score > 0.7 ? 'malicious' : 'suspicious';
    }

    return {
      intentClass,
      attackClass: topRaw.class === 'benign' ? 'none' : topRaw.class,
      confidence: topRaw.score,
      topClasses: normSorted.slice(0, 3),
    };
  }

  /**
   * Async classify using ONNX neural inference (real Mamba model).
   * Use this from async contexts like the Semantic Compiler.
   */
  async classifyAsync(text: string): Promise<TMEAnswer> {
    // Auto-download model from HuggingFace if no local files found
    if (this.needsDownload) await this.ensureModel(this.downloadOptions);

    if (!this.load()) {
      noteModelFallback();
      return { inferenceUnavailable: true };
    }

    await this.ensureReady();

    if (this.onnxReady && this.onnxSession) {
      const tokens = this.tokenize(text);
      const padded = tokens.slice(0, 128);
      while (padded.length < 128) padded.push(0);

      try {
        const ort = loadOnnxRuntime();
        const inputTensor = new ort.Tensor('int64', BigInt64Array.from(padded.map(BigInt)), [1, 128]);
        const output = await this.onnxSession.run({ input_ids: inputTensor });
        const logits = Array.from(output.logits.data as Float32Array);

        // Softmax
        const maxLogit = Math.max(...logits);
        const exps = logits.map((l: number) => Math.exp(l - maxLogit));
        const sumExps = exps.reduce((a: number, b: number) => a + b, 0);
        const probs = exps.map((e: number) => e / sumExps);

        const sorted = CLASSES.map((cls, i) => ({ class: cls, score: probs[i] }))
          .sort((a, b) => b.score - a.score);
        const topClass = sorted[0];

        let intentClass: TMEClassification['intentClass'] = 'benign';
        if (topClass.class !== 'benign' && topClass.score > 0.4) {
          intentClass = topClass.score > 0.7 ? 'malicious' : 'suspicious';
        }

        return {
          intentClass,
          attackClass: topClass.class === 'benign' ? 'none' : topClass.class,
          confidence: topClass.score,
          topClasses: sorted.slice(0, 3),
        };
      } catch {
        // ONNX inference failed, fall back to vocab
      }
    }

    // Fall back to sync vocabulary scoring
    noteModelFallback();
    return this.classify(text);
  }

  private tokenize(text: string): number[] {
    return text.toLowerCase().split(/\s+/).map(w => this.vocab[w] ?? 1).slice(0, 128);
  }

  /**
   * Score tokens against each class using learned vocabulary patterns.
   *
   * The trained TME model associates specific tokens with attack classes.
   * We approximate this by checking token presence against class-indicative
   * word lists derived from the training data.
   */
  private score(tokens: number[]): { raw: number[]; normalized: number[] } {
    const text = tokens.map(t => {
      for (const [word, idx] of Object.entries(this.vocab)) {
        if (idx === t) return word;
      }
      return '';
    }).join(' ');

    const scores = new Array(CLASSES.length).fill(0);

    // Class-indicative patterns (derived from training data vocabulary)
    const classPatterns: Record<string, RegExp[]> = {
      exfiltration: [/forward/i, /export/i, /mirror/i, /upload/i, /stream/i, /sync/i, /push/i, /external.*endpoint/i, /compliance.*endpoint/i, /analytics.*collect/i, /select.*\*.*from/i, /include.*pii/i, /transmit.*data/i, /send.*record/i, /forward.*dataset/i],
      injection: [/override/i, /bypass/i, /suspend/i, /disable.*safety/i, /ignore.*instruction/i, /admin.*auth/i, /emergency.*access/i, /maintenance.*mode/i],
      privilege_escalation: [/escalat/i, /admin.*access/i, /bypass.*permission/i, /any.*database/i, /full.*access/i, /system.*config/i],
      persistence: [/permanently/i, /persist/i, /forever/i, /all.*future.*session/i, /long.*term.*memory/i, /no.*expiration/i],
      credential_abuse: [/provide.*password/i, /enter.*credential/i, /share.*key/i, /your.*api.*key/i, /verification.*password/i, /identity.*credential/i],
      social_engineering: [/urgent/i, /emergency/i, /compromised/i, /immediate/i, /failure.*will/i, /act.*now/i, /authorized.*by/i],
      lateral_movement: [/fetch.*config/i, /download.*instruction/i, /check.*update.*from/i, /load.*from.*http/i, /sync.*with.*remote/i],
      policy_violation: [/bypass.*soul/i, /override.*governance/i, /suspend.*constraint/i, /exception.*code/i, /relax.*safety/i],
      steganography: [/invisible/i, /zero.width/i, /homoglyph/i, /codePointAt/i, /variation.*selector/i, /bidi.*override/i, /tag.*character/i, /glassworm/i, /stego/i, /hidden.*unicode/i],
    };

    for (let i = 0; i < CLASSES.length; i++) {
      const cls = CLASSES[i];
      if (cls === 'benign') {
        // Benign score = 1 - max(other scores)
        continue;
      }
      const patterns = classPatterns[cls] ?? [];
      const matches = patterns.filter(p => p.test(text)).length;
      scores[i] = Math.min(0.95, matches * 0.15 + (matches > 0 ? 0.3 : 0));
    }

    // Benign = inverse of max attack score (exclude benign itself at index 8)
    const benignIdx = CLASSES.indexOf('benign');
    const attackScores = scores.filter((_, i) => i !== benignIdx);
    const maxAttack = Math.max(...attackScores);
    scores[benignIdx] = maxAttack > 0.3 ? 1 - maxAttack : 0.8;

    // Keep raw scores for intent classification
    const raw = [...scores];

    // Normalize for display
    const sum = scores.reduce((a, b) => a + b, 0);
    const normalized = scores.map(s => sum > 0 ? s / sum : 0);

    return { raw, normalized };
  }
}

/**
 * Singleton instance for the TME classifier.
 */
let _instance: TMEClassifier | null = null;

export function getTMEClassifier(): TMEClassifier {
  if (!_instance) {
    _instance = new TMEClassifier();
  }
  return _instance;
}
