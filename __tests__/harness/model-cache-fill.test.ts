/**
 * The suite fetches the classifier model at most once per run
 * (__tests__/helpers/model-cache.ts, model-cache-setup.ts).
 *
 * `fillModelCache` fills one folder through the classifier's own download.
 * Here the model host is a local server on 127.0.0.1 that serves stand-in
 * files of the pinned sizes and counts every connection and request, and the
 * pin check vouches for exactly the stand-in bytes the test placed: a file
 * with any other content fails its pin as a real one would.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { basename, dirname, join } from 'node:path';
import { MODEL_FILES, TMEClassifier } from '../../src/nanomind-core/inference/tme-classifier';
import { fillModelCache, modelCacheComplete } from '../helpers/model-cache';
import { tempDir } from '../helpers/temp-dir';

const PROXY_VARIABLES = ['https_proxy', 'HTTPS_PROXY', 'http_proxy', 'HTTP_PROXY', 'no_proxy', 'NO_PROXY'];
const PINNED = Object.fromEntries(MODEL_FILES.map(f => [f.name, f.sha256]));

/** Stand-in bytes of each file's pinned size. The tokenizer parses as JSON. */
const STAND_IN: Record<string, Buffer> = Object.fromEntries(MODEL_FILES.map((f, i) => [
  f.name,
  f.name === 'tokenizer.json' ? Buffer.from('{"the": 2}'.padEnd(f.bytes, '\n')) : Buffer.alloc(f.bytes, i + 1),
]));
const sha256 = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');
const STAND_IN_SHA256 = Object.fromEntries(Object.entries(STAND_IN).map(([name, b]) => [name, sha256(b)]));

/** The pinned sha256 for a stand-in file's exact bytes; the real sha256 for any other. */
function vouch(name: string, actual: string): string {
  return STAND_IN_SHA256[name] === actual ? PINNED[name] : actual;
}

interface ModelHost { port: number; connections: number; requests: string[]; close(): Promise<void> }

async function modelHost(status = 200): Promise<ModelHost> {
  const host: ModelHost = { port: 0, connections: 0, requests: [], close: async () => {} };
  const server = http.createServer((req, res) => {
    host.requests.push(req.url ?? '');
    const body = STAND_IN[basename(req.url ?? '')];
    if (status !== 200 || !body) { res.writeHead(status === 200 ? 404 : status); res.end(); return; }
    res.writeHead(200, { 'content-length': body.length });
    res.end(body);
  });
  server.on('connection', () => { host.connections += 1; });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  host.port = (server.address() as { port: number }).port;
  host.close = () => new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()); });
  return host;
}

describe('the suite fills its model folder once', () => {
  let host: ModelHost;

  beforeEach(async () => {
    for (const name of PROXY_VARIABLES) vi.stubEnv(name, '');
    host = await modelHost();
    // The classifier's requests go to the local host, one connection each.
    vi.spyOn(https, 'get').mockImplementation(((url: string | URL, opts: https.RequestOptions, cb: (res: http.IncomingMessage) => void) => {
      return http.get({ ...opts, agent: false, protocol: 'http:', host: '127.0.0.1', port: host.port, path: new URL(String(url)).pathname }, cb);
    }) as unknown as typeof https.get);
    const hashBytes = (TMEClassifier as any).hashFileBytes;
    vi.spyOn(TMEClassifier as any, 'hashFileBytes').mockImplementation((path: unknown, bytes: unknown) =>
      vouch(basename(String(path)), hashBytes.call(TMEClassifier, path, bytes)));
    vi.spyOn(TMEClassifier as any, 'computeHash').mockImplementation(async (path: unknown) =>
      vouch(basename(String(path)), sha256(readFileSync(String(path)))));
    vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    await host.close();
  });

  it('called twice, it downloads once and leaves the three pinned files', async () => {
    const dir = join(tempDir('hma-model-cache-'), 'rev');

    const first = await fillModelCache(dir);
    const second = await fillModelCache(dir);

    expect(first).toEqual({ ok: true, downloaded: true });
    expect(second).toEqual({ ok: true, downloaded: false });
    expect(host.requests.map(r => basename(r)).sort()).toEqual(MODEL_FILES.map(f => f.name).sort());
    expect(modelCacheComplete(dir)).toBe(true);
    for (const f of MODEL_FILES) expect(readFileSync(join(dir, f.name)).equals(STAND_IN[f.name])).toBe(true);
    // Nothing is left beside the folder: no lock, no staging folder.
    expect(readdirSync(dirname(dir))).toEqual(['rev']);
  });

  it('called with a complete folder, it opens no connection', async () => {
    const dir = tempDir('hma-model-cache-');
    for (const f of MODEL_FILES) writeFileSync(join(dir, f.name), STAND_IN[f.name]);

    expect(await fillModelCache(dir)).toEqual({ ok: true, downloaded: false });
    expect(host.connections).toBe(0);
  });

  it('fetches only a file that fails its pin, and replaces it', async () => {
    const dir = tempDir('hma-model-cache-');
    for (const f of MODEL_FILES) writeFileSync(join(dir, f.name), STAND_IN[f.name]);
    const altered = Buffer.from(STAND_IN['nanomind-tme.onnx.data']);
    altered[1000] ^= 0xff;
    writeFileSync(join(dir, 'nanomind-tme.onnx.data'), altered);
    // Non-vacuity: one changed byte fails the pin.
    expect(modelCacheComplete(dir)).toBe(false);

    expect(await fillModelCache(dir)).toEqual({ ok: true, downloaded: true });
    expect(host.requests.map(r => basename(r))).toEqual(['nanomind-tme.onnx.data']);
    expect(modelCacheComplete(dir)).toBe(true);
  });

  it('two callers at once download once and leave one complete set of files', async () => {
    const dir = join(tempDir('hma-model-cache-'), 'rev');

    const results = await Promise.all([fillModelCache(dir), fillModelCache(dir)]);

    expect(results.filter(r => r.downloaded)).toHaveLength(1);
    expect(results.every(r => r.ok)).toBe(true);
    expect(host.requests).toHaveLength(MODEL_FILES.length);
    expect(readdirSync(dir).sort()).toEqual(MODEL_FILES.map(f => f.name).sort());
    expect(modelCacheComplete(dir)).toBe(true);
    expect(readdirSync(dirname(dir))).toEqual(['rev']);
  });

  it('a lock left by a process that no longer runs is taken over', async () => {
    const dir = join(tempDir('hma-model-cache-'), 'rev');
    // No process has id 2^22 + 1 on macOS or Linux by default (pid_max is lower).
    mkdirSync(`${dir}.lock`, { recursive: true });
    writeFileSync(join(`${dir}.lock`, 'pid'), String(4_194_305));

    expect(await fillModelCache(dir, { lockWaitMs: 2_000 })).toEqual({ ok: true, downloaded: true });
    expect(existsSync(`${dir}.lock`)).toBe(false);
  });

  it('a failed download leaves no file and no lock, and says why', async () => {
    await host.close();
    host = await modelHost(503);
    const dir = join(tempDir('hma-model-cache-'), 'rev');

    const result = await fillModelCache(dir);

    expect(result.ok).toBe(false);
    expect(result.reason).toMatch(/download failed/);
    expect(host.requests.length).toBeGreaterThan(0);
    expect(existsSync(dir)).toBe(false);
    expect(readdirSync(dirname(dir))).toEqual([]);
  });
});

describe('the global setup', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.doUnmock('../helpers/model-cache');
    vi.resetModules();
  });

  it('leaves a NANOMIND_MODEL_DIR that is already set as it is and fetches nothing', async () => {
    const fill = vi.fn();
    vi.doMock('../helpers/model-cache', () => ({ fillModelCache: fill, MODEL_CACHE_DIR: '/unused' }));
    const { default: setup } = await import('../helpers/model-cache-setup');
    for (const value of ['', '/some/folder']) {
      vi.stubEnv('NANOMIND_MODEL_DIR', value);
      await setup();
      expect(process.env.NANOMIND_MODEL_DIR).toBe(value);
    }
    expect(fill).not.toHaveBeenCalled();
  });

  it('names the folder when the fill succeeds', async () => {
    vi.doMock('../helpers/model-cache', () => ({
      fillModelCache: async () => ({ ok: true, downloaded: false }),
      MODEL_CACHE_DIR: '/cache/rev',
    }));
    const { default: setup } = await import('../helpers/model-cache-setup');
    vi.stubEnv('NANOMIND_MODEL_DIR', undefined);
    await setup();
    expect(process.env.NANOMIND_MODEL_DIR).toBe('/cache/rev');
  });

  it('when the fill fails, says so in one line and leaves each scan to download on its own', async () => {
    vi.doMock('../helpers/model-cache', () => ({
      fillModelCache: async () => ({ ok: false, downloaded: false, reason: 'the download failed' }),
      MODEL_CACHE_DIR: '/cache/rev',
    }));
    const { default: setup } = await import('../helpers/model-cache-setup');
    vi.stubEnv('NANOMIND_MODEL_DIR', undefined);
    const lines: string[] = [];
    const write = vi.spyOn(process.stderr, 'write').mockImplementation((chunk: unknown) => { lines.push(String(chunk)); return true; });
    try {
      await setup();
    } finally {
      write.mockRestore();
    }
    // Empty is what the classifier treats as unset, and what a nested run
    // reads as "already decided".
    expect(process.env.NANOMIND_MODEL_DIR).toBe('');
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(/^model cache: .*\/cache\/rev.*the download failed.*downloads it on its own this run\.\n$/);
  });
});
