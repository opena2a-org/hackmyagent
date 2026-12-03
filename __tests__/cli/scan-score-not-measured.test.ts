/**
 * #1221 — `scan` of a reachable host with no open port among those scanned
 * printed `Score: -1/100 (N/A)`. Nothing was tested, so the number is not a
 * score; the text report says `Score: not measured` instead. `--json` keeps
 * `score: -1` and `grade: "N/A"` as before.
 *
 * The host is 127.0.0.1 with one port that refuses connections: a refusal
 * counts as an answer, so the host is reachable with no open port.
 *
 * The CLI is spawned asynchronously, as in scan-json-exit-parity.test.ts.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawn } from 'node:child_process';
import * as net from 'node:net';
import type { AddressInfo } from 'node:net';
import { assertDistFreshIfPresent, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFreshIfPresent);

async function closedPort(): Promise<number> {
  const probe = net.createServer();
  await new Promise<void>((resolve) => probe.listen(0, '127.0.0.1', resolve));
  const port = (probe.address() as AddressInfo).port;
  await new Promise<void>((resolve) => probe.close(() => resolve()));
  return port;
}

function run(args: string[]): Promise<{ code: number | null; stdout: string }> {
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
    child.stdout.on('data', (d) => { stdout += String(d); });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout }));
  });
}

describe('scan prints no -1/100 for a host with no open port', () => {
  it('a reachable host with no open port reads "Score: not measured"', async () => {
    const port = await closedPort();
    const text = await run(['scan', '127.0.0.1', '-p', String(port), '-t', '1000']);

    // Non-vacuity: the run is the reachable, no-open-port state.
    expect(text.stdout).toContain('Open Ports: None detected');
    expect(text.stdout).toMatch(/Host: reachable/);
    expect(text.stdout).toContain('SCAN-NO-OPEN-PORTS');

    expect(text.stdout).toMatch(/^Score: not measured$/m);
    expect(text.stdout).not.toContain('-1/100');
    expect(text.stdout).not.toMatch(/Score: -?\d+\/100/);
  });

  it('--json keeps score -1 and grade N/A for the same state', async () => {
    const port = await closedPort();
    const json = await run(['scan', '127.0.0.1', '-p', String(port), '-t', '1000', '--json']);
    const body = JSON.parse(json.stdout.slice(json.stdout.indexOf('{'))) as {
      score: number;
      grade: string;
      hostReachable: boolean;
    };
    expect(body.hostReachable).toBe(true);
    expect(body.score).toBe(-1);
    expect(body.grade).toBe('N/A');
  });
});
