/**
 * #588 — a downloaded target where no static check reads a file, and a member
 * nothing in the run reads cannot be opened.
 *
 * The archive holds a Go source below the top level, which only the semantic
 * analyzer reads, and `sub/data.bin`, which nothing reads. For a downloaded
 * target the analyzer and its file walk run after `scan()` has returned and
 * the unread-input record is settled, so the walk adds nothing to that
 * record. The record of a downloaded target holds what the scan's own checks
 * could not read, and here no check tried to read a file: it is empty, with
 * `data.bin` readable and at mode 000 alike. These cases hold that record and
 * the verdict over it as they are. What the walk records on a local tree is
 * held by `non-candidate-unread-input.test.ts`.
 *
 * With `data.bin` at mode 000 the run is what it is with `data.bin` readable:
 * no file was read, so it is not measured, for that reason and in that
 * sentence, at exit 2. It does not say that every file it discovered could
 * not be read: `pkg/main.go` was discovered and is readable.
 *
 * The archive is served from this process, so the runs are asynchronous.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as path from 'node:path';
import * as zlib from 'node:zlib';
import { assertDistFreshIfPresent, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tarBytes } from '../helpers/archive-fixtures';
import { tempDir } from '../helpers/temp-dir';

const SOURCE = 'package main\n\nfunc main() {}\n';
const file = (name: string, text: string, mode: number) => ({ name, kind: 'file' as const, data: Buffer.from(text), mode });
const ARCHIVES: Record<string, Buffer> = {
  // Every member readable.
  '/readable.tar.gz': zlib.gzipSync(tarBytes([file('agent/pkg/main.go', SOURCE, 0o644), file('agent/sub/data.bin', 'ok\n', 0o644)])),
  // The member nothing reads is unreadable.
  '/walk-only.tar.gz': zlib.gzipSync(tarBytes([file('agent/pkg/main.go', SOURCE, 0o644), file('agent/sub/data.bin', 'ok\n', 0o000)])),
};

interface Run {
  status: number | null;
  measured: boolean;
  reason?: string;
  detail?: string;
  examined: number;
  unread: { count: number };
}

let server: http.Server;
const runs = new Map<string, Run>();

function check(url: string): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, 'check', url, '--no-registry', '--json'], {
      env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: tempDir('hma-home-') },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    const killer = setTimeout(() => child.kill('SIGKILL'), 240_000);
    child.on('error', (e) => { clearTimeout(killer); reject(e); });
    child.on('close', (status) => { clearTimeout(killer); resolve({ status, stdout, stderr }); });
  });
}

beforeAll(async () => {
  assertDistFreshIfPresent();
  // The premise of every case below; a user the mode does not deny (root) stops here.
  const probe = path.join(tempDir('hma-588-remote-probe-'), 'probe');
  fs.writeFileSync(probe, 'x');
  fs.chmodSync(probe, 0o000);
  try {
    expect(() => fs.readFileSync(probe)).toThrow(/EACCES/);
  } finally {
    fs.chmodSync(probe, 0o644);
  }

  server = http.createServer((req, res) => {
    const bytes = ARCHIVES[req.url ?? ''];
    if (!bytes) { res.writeHead(404); res.end(); return; }
    res.writeHead(200, { 'content-type': 'application/gzip', 'content-length': bytes.length });
    res.end(bytes);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  if (!address || typeof address !== 'object') throw new Error('the archive server has no port');
  await Promise.all(Object.keys(ARCHIVES).map(async (name) => {
    const { status, stdout, stderr } = await check(`http://127.0.0.1:${address.port}${name}`);
    try {
      const body = JSON.parse(stdout.slice(stdout.indexOf('{')));
      runs.set(name, {
        status,
        measured: body.coverage.measured,
        reason: body.coverage.reason,
        detail: body.coverage.detail,
        examined: body.coverage.examined,
        unread: body.coverage.unreadableInputs,
      });
    } catch (e) {
      throw new Error(`check --json ${name}: ${String(e)}\n${stdout}\n${stderr}`);
    }
  }));
}, 300_000);

afterAll(async () => {
  if (server) await new Promise<void>((resolve) => server.close(() => resolve()));
});

describe('#588 check <url> over an archive no static check reads a file of', () => {
  it('CONTROL: every member readable — no file was read, so the run is not measured for that reason', () => {
    const r = runs.get('/readable.tar.gz')!;
    expect(r).toMatchObject({ status: 2, measured: false, reason: 'nothing-to-examine', examined: 0 });
    expect(r.detail).toMatch(/^No file was read from /);
  });

  it('a member nothing reads is unreadable — the same exit code, reason and sentence', () => {
    const readable = runs.get('/readable.tar.gz')!;
    const r = runs.get('/walk-only.tar.gz')!;
    expect(r).toMatchObject({ status: 2, measured: false, reason: 'nothing-to-examine', examined: 0 });
    expect(r.detail).toMatch(/^No file was read from /);
    expect(r.detail).not.toContain('Every file discovered');
    expect(r.detail!.replace('walk-only', 'readable')).toBe(readable.detail);
  });

  it.each(Object.keys(ARCHIVES))('%s: the walk adds nothing to the unread-input record of a downloaded target', (name) => {
    expect(runs.get(name)!.unread).toEqual({ count: 0, codes: {}, directories: 0 });
  });
});
