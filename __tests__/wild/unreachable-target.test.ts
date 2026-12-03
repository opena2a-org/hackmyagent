/**
 * #1111: `wild` against a target that gave no HTTP response walked every
 * fallback attack page anyway, one fetch and one --delay each. A closed port
 * took ~25s and a host that never answers took minutes, and the empty result
 * then scored 100/100 and exited 0. The run now stops after the file-level
 * fetches, exits 1 and says why, on both output channels.
 *
 * Every target is on 127.0.0.1: a port this test closed itself, a server that
 * accepts and never answers, port 9 (which fetch refuses to connect to), and a
 * server that answers 404 to everything (which is reachable and still scanned).
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execFile } from 'node:child_process';
import * as http from 'node:http';
import * as net from 'node:net';
import type { AddressInfo } from 'node:net';
import * as path from 'node:path';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const CLI = path.join(__dirname, '..', '..', 'dist', 'cli.js');

/** Asynchronous on purpose: the servers below run on this process's event loop. */
function run(args: string[]): Promise<{ status: number; out: string; err: string; ms: number }> {
  const start = Date.now();
  return new Promise((resolve) => {
    execFile(
      process.execPath,
      [CLI, ...args],
      { encoding: 'utf-8', timeout: 90_000, env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: tempDir('hma-home-') } },
      (error, stdout, stderr) => {
        const code = error && typeof (error as { code?: unknown }).code === 'number' ? (error as { code: number }).code : error ? -1 : 0;
        resolve({ status: code, out: stdout, err: stderr, ms: Date.now() - start });
      },
    );
  });
}

function listen(server: net.Server): Promise<number> {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve((server.address() as AddressInfo).port)));
}

describe('#1111 wild stops on a target that gives no response', { timeout: 180_000 }, () => {
  let closedPort: number;
  let silent: http.Server;
  let silentBase: string;
  let notFound: http.Server;
  let notFoundBase: string;

  beforeAll(async () => {
    assertDistFresh();
    // A port that was just listened on and closed: connecting to it is refused.
    const probe = net.createServer();
    closedPort = await listen(probe);
    await new Promise<void>((resolve) => probe.close(() => resolve()));

    // Accepts the connection and never writes a byte.
    silent = http.createServer(() => { /* never answers */ });
    silentBase = `http://127.0.0.1:${await listen(silent)}`;

    notFound = http.createServer((_req, res) => {
      res.writeHead(404, { 'content-type': 'text/plain' });
      res.end('not found');
    });
    notFoundBase = `http://127.0.0.1:${await listen(notFound)}`;
  });

  afterAll(async () => {
    for (const s of [silent, notFound]) {
      s.closeAllConnections();
      await new Promise<void>((resolve) => s.close(() => resolve()));
    }
  });

  function expectRefused(r: { status: number; out: string; err: string }, base: string, reason: RegExp): void {
    expect(r.status, r.out + r.err).toBe(1);
    expect(r.err).toContain(`Could not reach ${base}: none of robots.txt, llms.txt, sitemap.xml got a response (`);
    expect(r.err).toMatch(reason);
    expect(r.err).toContain('nothing was scanned');
    expect(r.out).not.toMatch(/Wild Resilience Score|"wildResilienceScore"|Attack Pages/);
  }

  it('a closed port exits 1 within seconds, at the default delay, with no score', async () => {
    const base = `http://127.0.0.1:${closedPort}`;
    for (const json of [false, true]) {
      const r = await run(['wild', base, '--timeout', '2000', ...(json ? ['--json'] : [])]);
      expectRefused(r, base, /ECONNREFUSED/);
      // The page walk alone is 48 x the 500 ms default delay.
      expect(r.ms, `took ${r.ms} ms`).toBeLessThan(15_000);
    }
  });

  it('wild http://127.0.0.1:9 --timeout 2000 exits 1 within seconds', async () => {
    const r = await run(['wild', 'http://127.0.0.1:9', '--timeout', '2000']);
    expectRefused(r, 'http://127.0.0.1:9', /\(.+\)/);
    expect(r.ms, `took ${r.ms} ms`).toBeLessThan(15_000);
  });

  it('a host that never answers is given up on after the three file fetches time out', async () => {
    const r = await run(['wild', silentBase, '--timeout', '500']);
    expectRefused(r, silentBase, /no response within 500 ms/);
    // Three timeouts and two short pauses; the page walk would add 48 x (500 + 500) ms.
    expect(r.ms, `took ${r.ms} ms`).toBeLessThan(20_000);
  });

  it('a target that answers 404 to everything is reachable and is scanned', async () => {
    const r = await run(['wild', notFoundBase, '--delay', '0']);
    expect(r.err).not.toContain('Could not reach');
    expect(r.out, r.err).toContain('robots.txt: 404 [clean]');
    expect(r.out).toContain('Wild Resilience Score:');
    expect(r.out).toContain('Pages Scanned: 48');
  });
});
