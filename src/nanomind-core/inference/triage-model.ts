/**
 * Triage model: one advisory number per finding, from a small model loaded by
 * its sha256.
 *
 * `secure --triage-notes <sha256>` is the only caller. The person who runs the
 * scan names the model by the sha256 of its file; the file is loaded only
 * when its bytes hash to that value, the way the intent classifier loads its
 * pinned files (size bound first, then sha256, then a session created from
 * the checked bytes and never from the path).
 *
 * What this module does not do:
 *
 *  - It fetches nothing. The file is read from a folder on this machine, the
 *    ones the classifier reads its model from. A model that is in none of
 *    them is absent, and an absent model scores nothing.
 *  - It reads no file of the scanned tree. A model file that resolves inside
 *    the scan target is passed over (see `isInsideScanTarget`).
 *  - It decides nothing. The number it returns is attached beside a finding
 *    as a note; no score, severity, verdict or exit code reads it.
 *
 * The model's contract, for whoever trains one for this seat:
 *
 *   file    nanomind-triage.onnx, one self-contained ONNX graph
 *   input   `input_ids`, int64, shape [1, 256]: the UTF-8 bytes of the
 *           finding's check id, title and description joined by newlines,
 *           each byte plus one, cut at 256 and padded with zero
 *   output  the first output, a float tensor whose first value is the
 *           probability that the finding is real, in [0, 1]
 *
 * An output outside that range, or one that is not a number, gives no note.
 */

import { readFileSync, realpathSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { homedir } from 'node:os';
import { isPathWithinDirectory } from '../../hardening/contain';
import { loadOnnxRuntime, onnxRuntimeLoadsQuietly } from './onnx-runtime';

/** The file name a triage model is looked for under, in each model folder. */
export const TRIAGE_MODEL_FILE = 'nanomind-triage.onnx';

/** The length of the `input_ids` row. */
export const TRIAGE_INPUT_LENGTH = 256;

/**
 * A file larger than this is not read. The seat is for a small model, and the
 * bound keeps a wrong file in a model folder from being read whole.
 */
const TRIAGE_MODEL_MAX_BYTES = 64 * 1024 * 1024;

/**
 * The threshold in force for a model, by the sha256 of its file. A threshold
 * is entered here once it has been set for that exact file. No model has one
 * yet, so every note says "pending", and while it does the note is the only
 * thing the model produces.
 */
const TRIAGE_THRESHOLDS: Readonly<Record<string, number>> = Object.freeze({});

/** The note attached beside one finding. Advisory: nothing else reads it. */
export interface TriageNote {
  /** The model's probability that the finding is real, in [0, 1]. */
  probabilityReal: number;
  /** The threshold in force for this model, or "pending" when none is set. */
  threshold: number | 'pending';
  /** The sha256 of the model file that produced the number. */
  modelSha256: string;
}

/** The parts of a finding the model reads. */
export interface TriageInput {
  checkId: string;
  name?: string;
  description?: string;
}

export interface TriageModelOptions {
  /** A folder to look in before the standing ones. */
  modelDir?: string;
  /** The scan target. A model file inside it is not read. */
  scanRoot?: string;
}

/** A loaded model, or the reason there is none. */
export type TriageModelLoad =
  | { ok: true; model: TriageModel }
  | { ok: false; reason: string };

/** `value` as a sha256 in lower-case hex, or null when it is not one. */
export function parseTriagePin(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const pin = value.trim().toLowerCase();
  return /^[0-9a-f]{64}$/.test(pin) ? pin : null;
}

/**
 * The folders a triage model is read from, in order: the caller's own, then
 * the ones the classifier reads its model from. The working directory is not
 * one of them, for the classifier's reason: a scan is often run from the root
 * of the tree it scans.
 */
export function triageModelFolders(modelDir?: string): string[] {
  const home = homedir();
  const folders = [
    modelDir,
    process.env.NANOMIND_MODEL_DIR,
    join(__dirname, '..', '..', '..', 'models'),
    join(home, '.nanomind', 'models'),
    join(home, '.opena2a', 'nanomind', 'models'),
  ].filter((folder): folder is string => typeof folder === 'string' && folder !== '');
  return [...new Set(folders)];
}

/**
 * True when `file` resolves inside `scanRoot`, links followed on both. The
 * model is the scanner's own file; one that sits in the tree being scanned is
 * content of that tree and is not loaded. A path that cannot be resolved is
 * treated as inside, so it is not read either.
 */
function isInsideScanTarget(file: string, scanRoot: string | undefined): boolean {
  if (scanRoot === undefined) return false;
  try {
    return isPathWithinDirectory(realpathSync(file), realpathSync(scanRoot));
  } catch {
    return true;
  }
}

/**
 * The bytes of the triage model in `folder` when they hash to `pin`, or null.
 * The size is read first, so a file over the bound is never read whole, and
 * the caller builds the session from these bytes without opening the path
 * again.
 */
function readPinnedTriageModel(folder: string, pin: string, scanRoot: string | undefined): Buffer | null {
  const file = join(folder, TRIAGE_MODEL_FILE);
  try {
    const stat = statSync(file);
    if (!stat.isFile() || stat.size === 0 || stat.size > TRIAGE_MODEL_MAX_BYTES) return null;
    if (isInsideScanTarget(file, scanRoot)) return null;
    const bytes = readFileSync(file);
    return createHash('sha256').update(bytes).digest('hex') === pin ? bytes : null;
  } catch {
    return null;
  }
}

/** The `input_ids` row for one finding. */
export function triageInputIds(input: TriageInput): bigint[] {
  const text = [input.checkId, input.name ?? '', input.description ?? ''].join('\n');
  const bytes = Buffer.from(text, 'utf8').subarray(0, TRIAGE_INPUT_LENGTH);
  const ids = new Array<bigint>(TRIAGE_INPUT_LENGTH).fill(0n);
  for (let i = 0; i < bytes.length; i++) ids[i] = BigInt(bytes[i] + 1);
  return ids;
}

/** onnxruntime's ERROR severity, as the classifier sets it. */
const ORT_SEVERITY_ERROR = 3;

export class TriageModel {
  private released = false;

  private constructor(
    private readonly session: any,
    private readonly ort: any,
    /** The sha256 of the model file this session was created from. */
    readonly sha256: string,
    /** The threshold in force for this model, or "pending". */
    readonly threshold: number | 'pending',
  ) {}

  /**
   * Load the model whose file hashes to `pin`. Never throws: a model that is
   * absent, fails its check or cannot be started gives the reason instead.
   */
  static async load(pin: string, options: TriageModelOptions = {}): Promise<TriageModelLoad> {
    const sha256 = parseTriagePin(pin);
    if (sha256 === null) return { ok: false, reason: 'the value is not a sha256 (64 hex characters)' };

    let bytes: Buffer | null = null;
    for (const folder of triageModelFolders(options.modelDir)) {
      bytes = readPinnedTriageModel(folder, sha256, options.scanRoot);
      if (bytes !== null) break;
    }
    if (bytes === null) {
      return { ok: false, reason: `no ${TRIAGE_MODEL_FILE} with that sha256 is in a model folder on this machine` };
    }

    try {
      // Where loading the runtime prints to the report, it is not loaded.
      if (!onnxRuntimeLoadsQuietly()) return { ok: false, reason: 'the model runtime cannot be loaded quietly on this machine' };
      const ort = loadOnnxRuntime();
      try {
        if (ort.env) ort.env.logLevel = 'error';
      } catch {
        // The session option below sets the same level on its own.
      }
      const session = await ort.InferenceSession.create(bytes, { logSeverityLevel: ORT_SEVERITY_ERROR });
      const known = TRIAGE_THRESHOLDS[sha256];
      const threshold = typeof known === 'number' && known >= 0 && known <= 1 ? known : 'pending';
      return { ok: true, model: new TriageModel(session, ort, sha256, threshold) };
    } catch {
      return { ok: false, reason: 'the model file passed its sha256 check but could not be started' };
    }
  }

  /**
   * The model's probability that the finding is real, or null when the model
   * gave no usable number. Null is never replaced by a default.
   */
  async probabilityReal(input: TriageInput): Promise<number | null> {
    if (this.released) return null;
    try {
      const ids = new this.ort.Tensor('int64', BigInt64Array.from(triageInputIds(input)), [1, TRIAGE_INPUT_LENGTH]);
      const output = await this.session.run({ input_ids: ids });
      const first = output[this.session.outputNames[0]];
      const value = Number(first?.data?.[0]);
      return Number.isFinite(value) && value >= 0 && value <= 1 ? value : null;
    } catch {
      return null;
    }
  }

  /** The note for one finding, or null when the model gave no usable number. */
  async note(input: TriageInput): Promise<TriageNote | null> {
    const probabilityReal = await this.probabilityReal(input);
    if (probabilityReal === null) return null;
    return { probabilityReal, threshold: this.threshold, modelSha256: this.sha256 };
  }

  /** Close the session. The model scores nothing afterwards. */
  async release(): Promise<void> {
    if (this.released) return;
    this.released = true;
    try {
      await this.session.release();
    } catch {
      // A session that fails to close is not retried.
    }
  }
}
