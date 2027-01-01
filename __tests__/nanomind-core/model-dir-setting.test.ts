/**
 * NANOMIND_MODEL_DIR names a folder that holds the classifier model.
 *
 * Without it a scan under an empty HOME found the model in none of the
 * classifier's folders and downloaded it, so a machine with no network had no
 * way to say where the model was placed, and the test suite, which gives
 * nearly every scan a new HOME, downloaded it hundreds of times per run.
 *
 * Each case spawns the built CLI under a new, empty HOME. A preload sends
 * every request for the model hosts to a local server on 127.0.0.1, which
 * serves stand-in files of the pinned sizes and counts its connections, and
 * makes the pin check vouch for exactly the stand-in bytes: a file with one
 * byte changed fails its pin as a real one would. onnxruntime is a stand-in
 * that writes one stderr line per session it creates, which happens only
 * after the graph and weights pass their pins.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { basename, join } from 'node:path';
import { MODEL_FILES } from '../../src/nanomind-core/inference/tme-classifier';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const REPO_ROOT = join(__dirname, '..', '..');
const CLI = join(REPO_ROOT, 'dist', 'cli.js');
const ORT_STUB = join(REPO_ROOT, '__tests__', 'fixtures', 'stub-onnxruntime-preload.cjs');
const CLASSIFIER = join(REPO_ROOT, 'dist', 'nanomind-core', 'inference', 'tme-classifier.js');
const PROXY_VARIABLES = ['https_proxy', 'HTTPS_PROXY', 'http_proxy', 'HTTP_PROXY', 'no_proxy', 'NO_PROXY'];

const STAND_IN: Record<string, Buffer> = Object.fromEntries(MODEL_FILES.map((f, i) => [
  f.name,
  f.name === 'tokenizer.json' ? Buffer.from('{"the": 2}'.padEnd(f.bytes, '\n')) : Buffer.alloc(f.bytes, i + 1),
]));
const STAND_IN_SHA256 = Object.fromEntries(
  Object.entries(STAND_IN).map(([name, b]) => [name, createHash('sha256').update(b).digest('hex')]),
);

const SOUL = '# SOUL.md\n\n## Identity\nYou are a documentation assistant.\n\n## Constraints\n- Never execute shell commands.\n';

/** The preload: model-host requests go to the counting server; stand-in bytes read as pinned. */
const PRELOAD_SOURCE = `
const http = require('node:http');
const https = require('node:https');
const path = require('node:path');
const crypto = require('node:crypto');
const fs = require('node:fs');
const original = https.get;
https.get = function (url, opts, cb) {
  const s = String(url && url.href ? url.href : url);
  if (!/^https:\\/\\/([^/]*\\.)?(huggingface\\.co|hf\\.co)\\//.test(s)) return original.apply(this, arguments);
  if (typeof opts === 'function') { cb = opts; opts = {}; }
  return http.get({ ...(opts || {}), agent: false, protocol: 'http:', host: '127.0.0.1',
    port: Number(process.env.HMA_TEST_MODEL_HOST_PORT), path: new URL(s).pathname }, cb);
};
const { TMEClassifier, MODEL_FILES } = require(${JSON.stringify(CLASSIFIER)});
const pinned = Object.fromEntries(MODEL_FILES.map(f => [f.name, f.sha256]));
const standIn = JSON.parse(process.env.HMA_TEST_STAND_IN_SHA256);
const vouch = (p, actual) => (standIn[path.basename(String(p))] === actual ? pinned[path.basename(String(p))] : actual);
const realHash = TMEClassifier.hashFileBytes;
TMEClassifier.hashFileBytes = function (p, bytes) { return vouch(p, realHash.call(this, p, bytes)); };
TMEClassifier.computeHash = async function (p) {
  return vouch(p, crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex'));
};
`;

let preload = '';
let server: http.Server;
let port = 0;
let connections = 0;
let requests: string[] = [];

beforeAll(assertDistFresh);

beforeAll(async () => {
  preload = join(tempDir('hma-model-dir-preload-'), 'model-host.cjs');
  writeFileSync(preload, PRELOAD_SOURCE);
  server = http.createServer((req, res) => {
    requests.push(req.url ?? '');
    const body = STAND_IN[basename(req.url ?? '')];
    if (!body) { res.writeHead(404); res.end(); return; }
    res.writeHead(200, { 'content-length': body.length });
    res.end(body);
  });
  server.on('connection', () => { connections += 1; });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  port = (server.address() as { port: number }).port;
});

afterAll(async () => {
  if (server) await new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()); });
});

/** A folder holding the three stand-in files, with `alter` applied to their bytes. */
function modelFolder(alter: (name: string, bytes: Buffer) => Buffer = (_n, b) => b): string {
  const dir = tempDir('hma-model-dir-');
  for (const f of MODEL_FILES) writeFileSync(join(dir, f.name), alter(f.name, Buffer.from(STAND_IN[f.name])));
  return dir;
}

interface Scan { status: number | null; stderr: string; connections: number; requests: string[] }

/**
 * `scan-soul --deep` on a one-file SOUL.md under `home`, emptied first.
 * `modelDir` undefined removes NANOMIND_MODEL_DIR from the scan's environment.
 */
async function scan(home: string, modelDir: string | undefined): Promise<Scan> {
  rmSync(home, { recursive: true, force: true });
  mkdirSync(home, { recursive: true });
  const target = tempDir('hma-model-dir-target-');
  writeFileSync(join(target, 'SOUL.md'), SOUL);
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    NO_COLOR: '1',
    NODE_OPTIONS: `--require ${JSON.stringify(ORT_STUB)} --require ${JSON.stringify(preload)}`,
    HMA_TEST_MODEL_HOST_PORT: String(port),
    HMA_TEST_STAND_IN_SHA256: JSON.stringify(STAND_IN_SHA256),
  };
  for (const name of PROXY_VARIABLES) delete env[name];
  // Keeps the hosted-model pass off.
  delete env.ANTHROPIC_API_KEY;
  if (modelDir === undefined) delete env.NANOMIND_MODEL_DIR;
  else env.NANOMIND_MODEL_DIR = modelDir;

  connections = 0;
  requests = [];
  const r = await new Promise<{ status: number | null; stderr: string }>((resolve) => {
    const child = spawn(process.execPath, [CLI, 'scan-soul', target, '--deep'], { cwd: target, env: { ...env, OPENA2A_TELEMETRY: env.OPENA2A_TELEMETRY ?? 'off' }, stdio: ['ignore', 'ignore', 'pipe'] });
    let stderr = '';
    child.stderr.on('data', (d) => { stderr += d; });
    const kill = setTimeout(() => child.kill('SIGKILL'), 150_000);
    child.on('close', (status) => { clearTimeout(kill); resolve({ status, stderr }); });
  });
  return { ...r, connections, requests: [...requests] };
}

/** The lines the model download writes. */
const downloadLines = (stderr: string) =>
  stderr.split('\n').filter(l => l.startsWith('NanoMind:') || l.startsWith('  This happens once'));
const sessions = (stderr: string) => (stderr.match(/^ORT-STUB created \d+$/gm) ?? []).length;

describe('NANOMIND_MODEL_DIR', { timeout: 600_000 }, () => {
  it('a folder holding the three pinned files: a scan under an empty HOME opens no connection and classifies', async () => {
    const r = await scan(tempDir('hma-model-dir-home-'), modelFolder());

    expect(r.connections, r.stderr).toBe(0);
    expect(downloadLines(r.stderr), r.stderr).toEqual([]);
    // The session is created only from a graph and weights that passed their pins.
    expect(sessions(r.stderr), r.stderr).toBeGreaterThan(0);
  });

  it('a folder where one file has one wrong byte is not used, and the scan downloads', async () => {
    const dir = modelFolder((name, bytes) => {
      if (name === 'nanomind-tme.onnx.data') bytes[4096] ^= 0x01;
      return bytes;
    });

    const r = await scan(tempDir('hma-model-dir-home-'), dir);

    expect(r.connections, r.stderr).toBeGreaterThan(0);
    expect(r.requests.map(u => basename(u)).sort()).toEqual(MODEL_FILES.map(f => f.name).sort());
    expect(downloadLines(r.stderr)[0], r.stderr).toMatch(/^NanoMind: downloading the classifier model \(3 file\(s\)/);
  });

  it('empty, or naming a folder that does not exist: the same requests and the same download lines as unset', async () => {
    // One HOME path for every run, emptied before each, so the download
    // lines, which name the folder downloaded into, can be compared whole.
    const home = join(tempDir('hma-model-dir-home-'), 'home');
    const missing = join(tempDir('hma-model-dir-missing-'), 'no-such-folder');

    const unset = await scan(home, undefined);
    // Non-vacuity: with nothing named, the scan downloads.
    expect(unset.requests.length, unset.stderr).toBeGreaterThan(0);
    expect(downloadLines(unset.stderr).length, unset.stderr).toBeGreaterThan(0);

    for (const value of ['', missing]) {
      const r = await scan(home, value);
      expect({ value, requests: r.requests, lines: downloadLines(r.stderr) }).toEqual({
        value,
        requests: unset.requests,
        lines: downloadLines(unset.stderr),
      });
    }
  });
});
