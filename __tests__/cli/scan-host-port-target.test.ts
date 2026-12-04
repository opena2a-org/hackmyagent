/**
 * `scan <host>:<port>` scans that port, a target with a colon that is not a
 * port is refused naming the accepted form, and a scan that tested nothing
 * (unreachable, unresolved, or every scanned port closed) exits 2, not 0.
 *
 * Before: a run that reached no open port printed `Target unreachable` or
 * `no open ports` and exited 0, the code of a clean scan; and `host:http`
 * was handed to DNS as the name "host:http", which never resolved, so a live
 * server read as unreachable.
 *
 * The CLI is spawned asynchronously: the server lives in this process, and
 * `spawnSync` would block the event loop it needs to answer.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn } from 'node:child_process';
import * as http from 'node:http';
import * as net from 'node:net';
import type { AddressInfo } from 'node:net';
import { assertDistFreshIfPresent, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { parseTarget, resolvePorts, DEFAULT_PORTS } from '../../src/scanner/external-scanner';

beforeAll(assertDistFreshIfPresent);

let server: http.Server;
let port: number;

beforeAll(async () => {
  server = http.createServer((_req, res) => {
    res.writeHead(404);
    res.end('not found');
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  port = (server.address() as AddressInfo).port;
});

afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

async function closedPort(): Promise<number> {
  const probe = net.createServer();
  await new Promise<void>((resolve) => probe.listen(0, '127.0.0.1', resolve));
  const p = (probe.address() as AddressInfo).port;
  await new Promise<void>((resolve) => probe.close(() => resolve()));
  return p;
}

function run(args: string[]): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, ...args], {
      env: {
        ...process.env,
        NO_COLOR: '1',
        OPENA2A_TELEMETRY: 'off',
        HOME: tempDir('hma-home-'),
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += String(d); });
    child.stderr.on('data', (d) => { stderr += String(d); });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

describe('parseTarget: host:port', () => {
  it('splits a hostname, an IPv4 address and a bracketed IPv6 address from their port', () => {
    expect(parseTarget('example.com:8080')).toEqual({ hostname: 'example.com', urlPort: 8080 });
    expect(parseTarget('127.0.0.1:3000')).toEqual({ hostname: '127.0.0.1', urlPort: 3000 });
    expect(parseTarget('[::1]:3000')).toEqual({ hostname: '::1', urlPort: 3000 });
    expect(parseTarget('127.0.0.1:3000/status')).toEqual({ hostname: '127.0.0.1', urlPort: 3000 });
  });

  it('keeps every form it accepted without a port', () => {
    expect(parseTarget('example.com')).toEqual({ hostname: 'example.com', urlPort: undefined });
    expect(parseTarget('127.0.0.1')).toEqual({ hostname: '127.0.0.1', urlPort: undefined });
    expect(parseTarget('::1')).toEqual({ hostname: '::1' });
    expect(parseTarget('[::1]')).toEqual({ hostname: '::1', urlPort: undefined });
    expect(parseTarget('example.com/path')).toEqual({ hostname: 'example.com', urlPort: undefined });
    expect(parseTarget('https://example.com:8443/x')).toEqual({ hostname: 'example.com', urlPort: 8443, scheme: 'https' });
  });

  it('the port in the target is the port list, and -p overrides it', () => {
    expect(resolvePorts('example.com:8080')).toEqual([8080]);
    expect(resolvePorts('example.com')).toEqual(DEFAULT_PORTS);
    expect(resolvePorts('example.com:8080', [80])).toEqual([80]);
  });

  for (const bad of ['example.com:http', 'example.com:', 'example.com:0', 'example.com:65536', 'example.com:80:81', '[example.com]:80']) {
    it(`refuses "${bad}" and names the accepted form`, () => {
      expect(() => parseTarget(bad)).toThrow(/host:port/);
    });
  }
});

describe('scan host:port on the command line', () => {
  it('scans the named port of a live server and exits 0', async () => {
    const r = await run(['scan', `127.0.0.1:${port}`, '-t', '1000']);
    expect(r.stdout).toContain('(1 port,');
    expect(r.stdout).toContain(`Open Ports: ${port}`);
    expect(r.stdout).not.toContain('SCAN-UNREACHABLE');
    expect(r.code).toBe(0);
  });

  it('--json scans the named port of a live server and exits 0', async () => {
    const r = await run(['scan', `127.0.0.1:${port}`, '-t', '1000', '--json']);
    const body = JSON.parse(r.stdout.slice(r.stdout.indexOf('{'))) as { openPorts: number[]; hostReachable: boolean };
    expect(body.openPorts).toEqual([port]);
    expect(body.hostReachable).toBe(true);
    expect(r.code).toBe(0);
  });

  it('refuses a target whose port is not a number, naming the accepted form, at exit 1', async () => {
    const r = await run(['scan', '127.0.0.1:http', '-t', '500']);
    expect(r.stderr).toMatch(/host:port/);
    expect(r.stdout).not.toContain('Scanning');
    expect(r.code).toBe(1);
  });
});

describe('scan that tests nothing exits 2 (NOT MEASURED)', () => {
  it('an unresolvable name is unreachable and exits 2 on text and --json', async () => {
    const text = await run(['scan', 'scan-host-port.invalid:8080', '-t', '500']);
    expect(text.stdout).toContain('SCAN-UNREACHABLE');
    expect(text.stdout).toMatch(/Host: unreachable/);
    expect(text.stdout).toContain('NOT MEASURED');
    expect(text.code).toBe(2);

    const json = await run(['scan', 'scan-host-port.invalid:8080', '-t', '500', '--json']);
    const body = JSON.parse(json.stdout.slice(json.stdout.indexOf('{'))) as { hostReachable: boolean; score: number };
    expect(body.hostReachable).toBe(false);
    expect(body.score).toBe(-1);
    expect(json.code).toBe(2);
  });

  it('a host whose named port is closed tested nothing and exits 2 on text and --json', async () => {
    const closed = await closedPort();
    const text = await run(['scan', `127.0.0.1:${closed}`, '-t', '1000']);
    expect(text.stdout).toContain('SCAN-NO-OPEN-PORTS');
    expect(text.stdout).toMatch(/^Score: not measured$/m);
    expect(text.code).toBe(2);

    const json = await run(['scan', `127.0.0.1:${closed}`, '-t', '1000', '--json']);
    expect(json.code).toBe(2);
  });
});
