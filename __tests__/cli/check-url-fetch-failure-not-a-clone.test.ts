/**
 * #956 — `check <URL>` that fetches a URL, rather than cloning it, does not
 * report a failure as a failed clone or as a timeout because of what the URL
 * or the downloaded file name spells.
 *
 * Before: the catch of the URL arm printed
 * `Error: Could not clone repository from "<URL>".` and
 * `Verify the URL is accessible and contains a git repository.` for any error
 * whose message held `128` or `not found`, and
 * `Error: Fetching "<URL>" timed out. The target may be too large.` for any
 * error whose message held `timeout` or `Timeout`, whether or not a clone was
 * tried. A fetched archive that could not be unpacked is named in its error by
 * the file name from the URL, so `release-128.zip` read as a failed clone and
 * `timeout.zip` as a timeout. A URL with a user name or password is refused by
 * `fetch` with a message that quotes it as typed, so `128` or `Timeout` in the
 * password did the same. Now the clone lines are printed only for a clone, and
 * the timeout lines for a fetch only on the word in the message with the URL
 * as typed taken out, before the bytes arrived.
 *
 * The exit code (2) and the `--json` coverage document are unchanged; the
 * wire reason was already built from structured evidence
 * (__tests__/cli/check-url-unmeasured-exit.test.ts).
 *
 * Hermetic: the fixture server is a child process on loopback, and every
 * credential-bearing URL is refused by `fetch` before any connection. Every
 * credential is assembled at runtime.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync, spawn, type ChildProcess } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFresh);

// Answers every request with 200; the body of a GET is not an archive. The
// server runs in a child process because `spawnSync` blocks this worker's
// event loop for the whole CLI run.
const SERVER_SRC = `
const http = require('node:http');
const server = http.createServer((req, res) => {
  res.setHeader('content-type', 'application/zip');
  res.statusCode = 200;
  res.end(req.method === 'HEAD' ? undefined : 'this is not a zip archive');
});
server.listen(0, '127.0.0.1', () => {
  process.stdout.write(String(server.address().port) + '\\n');
});
`;

const CLONE_LINE = 'Could not clone repository';
const TIMEOUT_LINE = 'timed out';

let serverProc: ChildProcess;
let base = '';
let host = '';

beforeAll(async () => {
  const dir = tempDir('hma-956-srv-');
  const file = path.join(dir, 'server.js');
  fs.writeFileSync(file, SERVER_SRC);
  serverProc = spawn(process.execPath, [file], { stdio: ['ignore', 'pipe', 'ignore'] });
  const port = await new Promise<string>((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('fixture server did not start')), 10_000);
    serverProc.stdout!.once('data', (d) => { clearTimeout(t); resolve(String(d).trim()); });
    serverProc.once('exit', () => { clearTimeout(t); reject(new Error('fixture server exited')); });
  });
  host = `127.0.0.1:${port}`;
  base = `http://${host}`;
});

afterAll(() => {
  serverProc?.kill();
});

function run(target: string, json = false) {
  const r = spawnSync(process.execPath, [CLI, 'check', target, '--offline', ...(json ? ['--json'] : [])], {
    encoding: 'utf8',
    timeout: 120_000,
    maxBuffer: 64 * 1024 * 1024,
    env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: tempDir('hma-956-home-') },
  });
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

function coverage(stdout: string): { measured: boolean; reason: string } {
  return JSON.parse(stdout.slice(stdout.indexOf('{'), stdout.lastIndexOf('}') + 1)).coverage;
}

describe('#956 check of a fetched URL reports a fetch failure as one', { timeout: 300_000 }, () => {
  it('control: a fetched file that cannot be unpacked prints its error, exits 2', () => {
    const r = run(`${base}/release.zip`);
    expect(r.status, r.stderr).toBe(2);
    expect(r.stderr).toContain('Error scanning URL: release.zip: no zip end-of-central-directory record.');
    expect(r.stderr).not.toContain(CLONE_LINE);
    expect(r.stderr).not.toContain(TIMEOUT_LINE);
  });

  it('a fetched file named with 128 is not reported as a failed clone', () => {
    const r = run(`${base}/release-128.zip`);
    expect(r.status, r.stderr).toBe(2);
    expect(r.stderr).toContain('Error scanning URL: release-128.zip: no zip end-of-central-directory record.');
    expect(r.stderr).not.toContain(CLONE_LINE);
    expect(r.stderr).not.toContain('contains a git repository');
  });

  it('a fetched file named with timeout is not reported as a timeout', () => {
    const r = run(`${base}/timeout.zip`);
    expect(r.status, r.stderr).toBe(2);
    expect(r.stderr).toContain('Error scanning URL: timeout.zip: no zip end-of-central-directory record.');
    expect(r.stderr).not.toContain(TIMEOUT_LINE);
    expect(r.stderr).not.toContain('Try downloading manually');
  });

  it('the --json coverage of a fetched file named with 128 is unchanged: no-response, exit 2', () => {
    const r = run(`${base}/release-128.zip`, true);
    expect(r.status, r.stderr).toBe(2);
    const c = coverage(r.stdout);
    expect(c.measured).toBe(false);
    expect(c.reason).toBe('no-response');
  });

  it('128 in the password of a URL fetch refuses is not reported as a failed clone, and the password is not printed', () => {
    const secret = ['fake', 'pw', '128'].join('');
    const r = run(`http://fakeuser:${secret}@${host}/pkg.zip`);
    expect(r.status, r.stderr).toBe(2);
    expect(r.stderr).not.toContain(CLONE_LINE);
    expect(r.stderr).toContain(`Error scanning URL: `);
    expect(r.stderr).toContain(`${base}/pkg.zip`);
    expect(r.stderr).not.toContain(secret);
    expect(r.stderr).not.toContain('fakeuser');
  });

  it('Timeout in the password of a URL fetch refuses is not reported as a timeout, and the password is not printed', () => {
    const secret = ['fake', 'Timeout', 'pw'].join('');
    const r = run(`http://fakeuser:${secret}@${host}/pkg.zip`);
    expect(r.status, r.stderr).toBe(2);
    expect(r.stderr).not.toContain(TIMEOUT_LINE);
    expect(r.stderr).toContain(`Error scanning URL: `);
    expect(r.stderr).toContain(`${base}/pkg.zip`);
    expect(r.stderr).not.toContain(secret);
    expect(r.stderr).not.toContain('fakeuser');
  });
});
