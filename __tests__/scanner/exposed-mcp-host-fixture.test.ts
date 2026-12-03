/**
 * test-fixtures/exposed-mcp-host/serve.mjs keeps serving when a shell starts
 * it in the background, and still ends with a runner that holds its input.
 *
 * Before: the server ended as soon as its standard input reached its end. A
 * shell that runs `node serve.mjs port.txt &` gives a background job
 * /dev/null as standard input, so the server ended at once and a scan run
 * after it found nothing to reach. It now watches its input only when that
 * input is a pipe or a socket, which is what scripts/chooser-captures.mjs
 * gives it.
 */
import { describe, it, expect } from 'vitest';
import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import * as http from 'node:http';
import * as path from 'node:path';
import { tempDir } from '../helpers/temp-dir';

const SERVE = path.resolve(__dirname, '..', '..', 'test-fixtures', 'exposed-mcp-host', 'serve.mjs');

async function waitForPort(portFile: string): Promise<number> {
  for (let i = 0; i < 100; i++) {
    if (existsSync(portFile)) return Number(readFileSync(portFile, 'utf8').trim());
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`${SERVE} wrote no port to ${portFile}`);
}

function get(port: number, urlPath: string): Promise<number | string> {
  return new Promise((resolve) => {
    http
      .get({ host: '127.0.0.1', port, path: urlPath }, (res) => {
        res.resume();
        res.on('end', () => resolve(res.statusCode ?? 0));
      })
      .on('error', (e: NodeJS.ErrnoException) => resolve(e.code ?? 'error'));
  });
}

function exited(child: ChildProcess, ms: number): Promise<boolean> {
  if (child.exitCode !== null || child.signalCode !== null) return Promise.resolve(true);
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(false), ms);
    child.once('exit', () => {
      clearTimeout(timer);
      resolve(true);
    });
  });
}

describe('exposed-mcp-host serve.mjs', () => {
  it('started with /dev/null as standard input, as a shell starts a background job, it keeps serving until SIGTERM', async () => {
    const portFile = path.join(tempDir('hma-exposed-host-bg-'), 'port.txt');
    const child = spawn(process.execPath, [SERVE, portFile], { stdio: ['ignore', 'ignore', 'ignore'] });
    try {
      const port = await waitForPort(portFile);
      // Long enough for an end of input on /dev/null to have ended it.
      expect(await exited(child, 500)).toBe(false);
      expect(await get(port, '/mcp/tools')).toBe(200);
      expect(await get(port, '/mcp.json')).toBe(200);
      expect(await get(port, '/other')).toBe(404);
    } finally {
      child.kill('SIGTERM');
    }
    expect(await exited(child, 5000)).toBe(true);
  });

  it('started with a pipe as standard input, it ends when that pipe closes', async () => {
    const portFile = path.join(tempDir('hma-exposed-host-pipe-'), 'port.txt');
    const child = spawn(process.execPath, [SERVE, portFile], { stdio: ['pipe', 'ignore', 'ignore'] });
    try {
      const port = await waitForPort(portFile);
      expect(await get(port, '/mcp/tools')).toBe(200);
      child.stdin!.end();
      expect(await exited(child, 5000)).toBe(true);
      expect(child.exitCode).toBe(0);
    } finally {
      child.kill('SIGTERM');
    }
  });
});
