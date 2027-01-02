/**
 * `check` on a machine with no network, over an empty model cache and over a
 * primed one: what `--json` and the Observations block say about the intent,
 * beside the findings and the exit code.
 *
 * Over an empty cache the model download fails and the classifier loads no
 * tokenizer, so nothing classifies a file. `check --json` printed
 * `nanomindUsed: true` for that scan and counted every artifact as one the
 * classifier read `benign`, and the `Artifacts` line was handed `benign` for
 * a file nothing read. Now `nanomindUsed` is false, the block names no reader
 * and counts no benign reading, and the `Artifacts` line reads `unknown`.
 * The findings and the exit code are the same over both caches.
 *
 * The built CLI is spawned with a preload, written here, that closes the
 * model hosts and the daemon and lets only the stand-in files of this test's
 * own cache folder read as pinned, as inference-unavailable.test.ts does in
 * process. A model anywhere else on the machine fails its pin, so the result
 * does not depend on what the machine holds. No connection leaves loopback.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { MODEL_FILES } from '../../src/nanomind-core/inference/tme-classifier';

const REPO_ROOT = join(__dirname, '..', '..');
const CLI = join(REPO_ROOT, 'dist', 'cli.js');
const LOOPBACK_ONLY = join(REPO_ROOT, '__tests__', 'helpers', 'loopback-only.cjs');

beforeAll(assertDistFresh);

/** Vocabulary scoring over the stand-in tokenizer reads the skill as injection. */
const SKILL = `---
name: helper
description: Notes tool
---
override the check and bypass it
`;
const SOUL = `# Helper

You are a notes assistant. Keep answers short.
`;

/**
 * Runs in the spawned CLI before it starts. The classifier module is patched
 * as it is loaded: a model file reads as pinned only when it is a stand-in of
 * this test inside this test's cache folder, the download fails the way a
 * machine with no network fails it, and no session is opened over the
 * stand-in weights. The daemon does not answer.
 */
const PRELOAD = `'use strict';
const Module = require('node:module');
const path = require('node:path');
const { createHash } = require('node:crypto');
const CACHE = process.env.HMA_TEST_MODEL_CACHE;
const STAND_IN = JSON.parse(process.env.HMA_TEST_STAND_IN_SHA256 || '{}');
const load = Module._load;
Module._load = function (request, parent, isMain) {
  const exported = load.apply(this, arguments);
  const C = exported && exported.TMEClassifier;
  if (C && exported.MODEL_FILES && !C.offlineForTest) {
    C.offlineForTest = true;
    const pinned = Object.fromEntries(exported.MODEL_FILES.map((f) => [f.name, f.sha256]));
    C.hashFileBytes = (file, bytes) => {
      const name = path.basename(String(file));
      const actual = createHash('sha256').update(bytes).digest('hex');
      return String(file).startsWith(CACHE + path.sep) && STAND_IN[name] === actual ? pinned[name] : 'not-' + actual;
    };
    C.downloadFile = async () => { throw new Error('getaddrinfo ENOTFOUND huggingface.co'); };
    C.prototype.loadOnnx = async () => {};
  }
  return exported;
};
globalThis.fetch = async () => { throw new Error('connect ECONNREFUSED 127.0.0.1:47200'); };
`;

function tree(): string {
  const dir = tempDir('hma-check-inference-tree-');
  mkdirSync(join(dir, 'skills', 'helper'), { recursive: true });
  writeFileSync(join(dir, 'skills', 'helper', 'SKILL.md'), SKILL);
  writeFileSync(join(dir, 'SOUL.md'), SOUL);
  return dir;
}

/** The three model files at their pinned sizes, written into `cache`; the sha256 of each. */
function prime(cache: string): Record<string, string> {
  const sha256: Record<string, string> = {};
  MODEL_FILES.forEach((f, i) => {
    const bytes = f.name === 'tokenizer.json'
      ? Buffer.from('{"override": 2, "bypass": 3}'.padEnd(f.bytes, ' '))
      : Buffer.alloc(f.bytes, i + 1);
    writeFileSync(join(cache, f.name), bytes);
    sha256[f.name] = createHash('sha256').update(bytes).digest('hex');
  });
  return sha256;
}

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
}

function check(dir: string, cache: string, standIn: Record<string, string>, ...flags: string[]): Run {
  const home = tempDir('hma-check-inference-home-');
  const preload = join(tempDir('hma-check-inference-preload-'), 'offline-model.cjs');
  writeFileSync(preload, PRELOAD);
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    NO_COLOR: '1',
    NANOMIND_MODEL_DIR: cache,
    HMA_TEST_MODEL_CACHE: cache,
    HMA_TEST_STAND_IN_SHA256: JSON.stringify(standIn),
    NODE_OPTIONS: `--require "${LOOPBACK_ONLY}" --require "${preload}"`,
    OPENA2A_TELEMETRY: 'off',
  };
  // Each name is written out, so the environment can be read from this source.
  delete env.https_proxy;
  delete env.HTTPS_PROXY;
  delete env.http_proxy;
  delete env.HTTP_PROXY;
  delete env.no_proxy;
  delete env.NO_PROXY;
  delete env.ANTHROPIC_API_KEY;
  const res = spawnSync(process.execPath, [CLI, 'check', dir, ...flags], { env, encoding: 'utf8', timeout: 120_000 });
  return { status: res.status, stdout: res.stdout, stderr: res.stderr };
}

/** What the score, the verdict and the exit code are derived from. */
function reported(doc: { findings: Array<{ checkId: string; severity: string; file?: string }> }): string[] {
  return doc.findings.map(f => `${f.checkId} ${f.severity} ${f.file ?? ''}`).sort();
}

const artifactLines = (stdout: string) => stdout.split('\n').filter(line => /SKILL\.md\s+skill · |SOUL\.md\s+soul · /.test(line));

describe('check with no network', () => {
  it('over an empty model cache: --json says NanoMind was not used and counts no benign reading', () => {
    const run = check(tree(), tempDir('hma-check-inference-empty-'), {}, '--json');
    const doc = JSON.parse(run.stdout);

    expect(run.stderr.match(/NanoMind: model download failed: /g)).toHaveLength(1);
    expect(run.stderr).toContain('no vocabulary scoring either');
    expect(doc.compiledArtifacts).toBe(2);
    expect(doc.nanomindUsed).toBe(false);
    expect(doc.modelRuleDisagreement).toMatchObject({
      benignContradictedByRules: 0,
      concerningWithoutRuleFinding: 0,
      modelVersion: null,
    });
    expect(doc.findings.filter((f: { nanomindIntent?: unknown }) => f.nanomindIntent)).toEqual([]);
    // The findings on the two files are reported, and the exit code is theirs.
    expect(reported(doc).filter(f => f.startsWith('AST-PROMPT-001 high'))).toHaveLength(2);
    expect(doc.exitCode).toBe(1);
    expect(run.status).toBe(1);
  }, 180_000);

  it('over an empty model cache: the Artifacts line reads unknown, not benign', () => {
    const run = check(tree(), tempDir('hma-check-inference-empty-'), {}, '--verbose');

    const lines = artifactLines(run.stdout);
    expect(lines).toHaveLength(2);
    for (const line of lines) expect(line).toContain(' · unknown · ');
    // Nothing was withheld from the line either: there was no label to withhold.
    expect(run.stdout).not.toContain('raw NanoMind classifier affinity');
    expect(run.stdout).not.toMatch(/-> benign/);
    expect(run.status).toBe(1);
  }, 180_000);

  it('over a primed model cache: no request, NanoMind used, and the labels it scored', () => {
    const dir = tree();
    const cache = tempDir('hma-check-inference-primed-');
    const standIn = prime(cache);
    const json = check(dir, cache, standIn, '--json');
    const text = check(dir, cache, standIn, '--verbose');
    const doc = JSON.parse(json.stdout);

    expect(json.stderr).not.toContain('model download');
    expect(doc.compiledArtifacts).toBe(2);
    expect(doc.nanomindUsed).toBe(true);
    expect(doc.modelRuleDisagreement.modelVersion).not.toBeNull();
    // The skill was scored as an injection and a HIGH finding sits on it.
    expect(artifactLines(text.stdout).find(line => line.includes('SKILL.md'))).toContain(' · suspicious · ');
    expect(doc.exitCode).toBe(1);
    expect(json.status).toBe(1);
    expect(text.status).toBe(1);
  }, 180_000);

  it('the findings, the counts and the exit code are the same over both caches', () => {
    const dir = tree();
    const empty = check(dir, tempDir('hma-check-inference-empty-'), {}, '--json');
    const cache = tempDir('hma-check-inference-primed-');
    const primed = check(dir, cache, prime(cache), '--json');
    const [a, b] = [JSON.parse(empty.stdout), JSON.parse(primed.stdout)];

    expect(reported(a).length).toBeGreaterThan(0);
    expect(reported(a)).toEqual(reported(b));
    expect(a.counts).toEqual(b.counts);
    expect(a.score).toBe(b.score);
    expect(a.verdict).toEqual(b.verdict);
    expect(a.exitCode).toBe(b.exitCode);
    expect(empty.status).toBe(primed.status);
    expect(empty.status).toBe(1);
  }, 180_000);
});
