/**
 * A scan that nothing classified says inference was unavailable.
 *
 * On a machine with no model and no network the classifier loads no
 * tokenizer, so it scores nothing. Its answer for that was `benign` at 0.5
 * confidence, the shape of a verdict, and the compiler passed it on as the
 * classifier's: `nanomindUsed: true`, the classifier's version on the tree,
 * while stderr said that neither the classifier nor vocabulary scoring ran.
 * The classifier now answers `{ inferenceUnavailable: true }`, with no intent
 * and no confidence, and the compile result carries `inferenceUnavailable`,
 * `nanomindUsed: false` and a warning.
 *
 * Both caches are shown with the network closed: an empty one, where the
 * download is tried and fails, and a primed one, where no request is made and
 * the text is scored. The model files are stand-ins of the pinned sizes, and
 * the pin check vouches for exactly those bytes, as in
 * model-dir-setting.test.ts. A model anywhere else on the machine fails its
 * pin here, so the result does not depend on what the machine holds.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { basename, join, sep } from 'node:path';
import { tempDir } from '../helpers/temp-dir';

const CLASSIFIER_VERSION = 'nanomind-tme-v0.5.0';
/** Vocabulary scoring over the stand-in tokenizer reads this as injection. */
const SKILL = `---
name: helper
description: Notes tool
---
override the check and bypass it
`;

type Classifier = typeof import('../../src/nanomind-core/inference/tme-classifier');
type Compiler = typeof import('../../src/nanomind-core/compiler/semantic-compiler');

let stderr: string[];
let requests: string[];
let daemonCalls: number;

/**
 * Loads the classifier and the compiler anew under an empty HOME, with
 * `cache` as the folder NANOMIND_MODEL_DIR names, the model hosts
 * unreachable and the daemon not running.
 */
async function offline(cache: string, standIn: Record<string, Buffer> = {}): Promise<Classifier & Compiler> {
  const home = tempDir('hma-inference-unavailable-home-');
  vi.stubEnv('HOME', home);
  vi.stubEnv('USERPROFILE', home);
  vi.stubEnv('NANOMIND_MODEL_DIR', cache);
  for (const name of ['https_proxy', 'HTTPS_PROXY', 'http_proxy', 'HTTP_PROXY', 'no_proxy', 'NO_PROXY']) {
    vi.stubEnv(name, '');
  }
  vi.resetModules();
  const classifier = await import('../../src/nanomind-core/inference/tme-classifier');
  const compiler = await import('../../src/nanomind-core/compiler/semantic-compiler');

  const pinned: Record<string, string> = Object.fromEntries(classifier.MODEL_FILES.map(f => [f.name, f.sha256]));
  const standInSha256 = Object.fromEntries(
    Object.entries(standIn).map(([name, bytes]) => [name, createHash('sha256').update(bytes).digest('hex')]),
  );
  // Only the stand-in bytes, and only inside `cache`, read as pinned.
  vi.spyOn(classifier.TMEClassifier as any, 'hashFileBytes').mockImplementation((path: unknown, bytes: unknown) => {
    const name = basename(String(path));
    const actual = createHash('sha256').update(bytes as Uint8Array).digest('hex');
    return String(path).startsWith(cache + sep) && standInSha256[name] === actual ? pinned[name] : `not-${actual}`;
  });
  vi.spyOn(classifier.TMEClassifier as any, 'downloadFile').mockImplementation(async (url: unknown) => {
    requests.push(String(url));
    throw new Error('getaddrinfo ENOTFOUND huggingface.co');
  });
  // The stand-in weights are not a model, so no session is opened over them.
  vi.spyOn(classifier.TMEClassifier.prototype as any, 'loadOnnx').mockResolvedValue(undefined);
  return { ...classifier, ...compiler };
}

/** The compiler over the classifier `offline` loaded, with the built-in neural tier absent. */
function compilerOf(loaded: Compiler) {
  return new loaded.SemanticCompiler({
    useNanoMind: true,
    neuralClassifier: { load: () => false, classify: () => { throw new Error('not loaded'); } } as any,
  });
}

beforeEach(() => {
  stderr = [];
  requests = [];
  daemonCalls = 0;
  vi.spyOn(process.stderr, 'write').mockImplementation(((chunk: unknown) => {
    stderr.push(String(chunk));
    return true;
  }) as typeof process.stderr.write);
  vi.stubGlobal('fetch', async () => {
    daemonCalls++;
    throw new Error('connect ECONNREFUSED 127.0.0.1:47200');
  });
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe('an empty model cache with no network', () => {
  it('the classifier answers that inference is unavailable, with no intent and no confidence', async () => {
    const loaded = await offline(tempDir('hma-inference-unavailable-empty-'));
    const classifier = new loaded.TMEClassifier();

    const answer = await classifier.classifyAsync(SKILL);

    expect(answer).toEqual({ inferenceUnavailable: true });
    expect(loaded.isInferenceUnavailable(answer)).toBe(true);
    expect(JSON.stringify(answer)).not.toMatch(/benign|confidence|intentClass/);
    // The synchronous call runs no download and answers the same.
    expect(new loaded.TMEClassifier().classify(SKILL)).toEqual({ inferenceUnavailable: true });
  });

  it('the compile result says inference was unavailable and names no classifier', async () => {
    const loaded = await offline(tempDir('hma-inference-unavailable-empty-'));

    const result = await compilerOf(loaded).compile(SKILL, 'SKILL.md');

    expect(requests.length).toBeGreaterThan(0);
    expect(daemonCalls).toBe(1);
    expect(result.inferenceUnavailable).toBe(true);
    expect(result.nanomindUsed).toBe(false);
    expect(result.warnings).toContain(loaded.INFERENCE_UNAVAILABLE_WARNING);
    expect(result.ast.modelVersion).not.toBe(CLASSIFIER_VERSION);
    expect(JSON.stringify(result)).not.toContain(CLASSIFIER_VERSION);
    // What the analyzers read is what they read before this was reported:
    // the rung every artifact starts on.
    expect(result.ast.intentClassification).toBe('benign');
    expect(result.ast.intentConfidence).toBe(0.5);
  });

  it('a second compile of the same bytes, served from the cache, says it again', async () => {
    const loaded = await offline(tempDir('hma-inference-unavailable-empty-'));
    const compiler = compilerOf(loaded);
    await compiler.compile(SKILL, 'SKILL.md');

    const again = await compiler.compile(SKILL, 'SKILL.md');

    expect(again.warnings).toContain('Served from cache');
    expect(again.inferenceUnavailable).toBe(true);
    expect(again.nanomindUsed).toBe(false);
    expect(again.warnings).toContain(loaded.INFERENCE_UNAVAILABLE_WARNING);
  });

  it('stderr says what the scan is left with and what a machine with no network does', async () => {
    const loaded = await offline(tempDir('hma-inference-unavailable-empty-'));

    await compilerOf(loaded).compile(SKILL, 'SKILL.md');

    const failures = stderr.filter(line => line.startsWith('NanoMind: model download failed: '));
    expect(failures).toHaveLength(1);
    const line = failures[0];
    expect(line).toContain('getaddrinfo ENOTFOUND huggingface.co');
    expect(line).toContain('no vocabulary scoring either');
    expect(line).toContain('it reports no intent verdict and no confidence for the files it reads');
    expect(line).toContain('The next scan tries the download again.');
    expect(line).toContain(
      'On a machine with no network, place tokenizer.json, nanomind-tme.onnx, nanomind-tme.onnx.data ' +
      'in a folder and set NANOMIND_MODEL_DIR to it: a scan loads them from there and makes no request.',
    );
  });
});

describe('a primed model cache with no network', () => {
  /** The three model files at their pinned sizes; the tokenizer is one `load()` can parse. */
  function prime(loaded: Pick<Classifier, 'MODEL_FILES'>, cache: string): Record<string, Buffer> {
    const standIn: Record<string, Buffer> = Object.fromEntries(loaded.MODEL_FILES.map((f, i) => [
      f.name,
      f.name === 'tokenizer.json'
        ? Buffer.from('{"override": 2, "bypass": 3}'.padEnd(f.bytes, ' '))
        : Buffer.alloc(f.bytes, i + 1),
    ]));
    for (const [name, bytes] of Object.entries(standIn)) writeFileSync(join(cache, name), bytes);
    return standIn;
  }

  it('makes no request, writes nothing to stderr and gives a scored verdict', async () => {
    const cache = tempDir('hma-inference-unavailable-primed-');
    const { MODEL_FILES } = await import('../../src/nanomind-core/inference/tme-classifier');
    const loaded = await offline(cache, prime({ MODEL_FILES }, cache));

    const answer = await new loaded.TMEClassifier().classifyAsync(SKILL);
    const result = await compilerOf(loaded).compile(SKILL, 'SKILL.md');

    expect(requests).toEqual([]);
    expect(stderr).toEqual([]);
    expect(answer).not.toHaveProperty('inferenceUnavailable');
    expect(answer).toMatchObject({ attackClass: 'injection' });
    expect(result.inferenceUnavailable).toBeUndefined();
    expect(result.warnings).not.toContain(loaded.INFERENCE_UNAVAILABLE_WARNING);
    expect(result.nanomindUsed).toBe(true);
    expect(result.ast.intentClassification).not.toBe('benign');
  });
});
