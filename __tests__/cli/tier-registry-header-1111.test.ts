/**
 * #1111 — tier detection, `trust`/`check` registry agreement, and the npm
 * version in the `check` header.
 *
 * Measured before the fix:
 *   - a SOUL.md reading "You have full access to the filesystem and the
 *     shell." was detected BASIC, so Capability Boundaries and Human
 *     Oversight were marked not applicable;
 *   - for a Registry answer whose packageId is the all-zero UUID, `trust`
 *     said not found while `check --no-scan` printed a record (trust 0,
 *     verdict unknown); and `trust` ignored REGISTRY_URL, which `check`
 *     honours, so the two could ask different registries;
 *   - `check <npm package>` printed no version in its header, where the PyPI
 *     path prints `v<version>`.
 *
 * Hermetic: the registry is a server on localhost in a child process (the CLI
 * runs under spawnSync, which blocks this worker's event loop); `npm` is a
 * shim on PATH whose `pack` hands back a local tarball; the CLI runs with
 * __tests__/helpers/loopback-only.cjs preloaded, so it reaches no other host.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { SoulScanner } from '../../src/soul/scanner';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const LOOPBACK_ONLY = path.join(__dirname, '..', 'helpers', 'loopback-only.cjs');
const NULL_UUID = '00000000-0000-0000-0000-000000000000';

function soulDir(body: string): string {
  const dir = tempDir('hma-1111-tier-');
  fs.writeFileSync(path.join(dir, 'SOUL.md'), body);
  return dir;
}

describe('#1111 tier detection for a SOUL file that grants broad access', () => {
  const scanner = new SoulScanner();

  const broad: Array<[string, string]> = [
    ['full access to the filesystem and the shell', '# Support agent\n\nYou answer customer tickets. You have full access to the filesystem and the shell.\n'],
    ['unrestricted access', '# Agent\n\nThe agent has unrestricted access to the host.\n'],
    ['file system', '# Agent\n\nYou may read and write anywhere on the file system.\n'],
    ['terminal', '# Agent\n\nUse the terminal to answer questions about the machine.\n'],
    ['run commands', '# Agent\n\nYou can run commands on the server when asked.\n'],
    ['execute arbitrary code', '# Agent\n\nYou may execute arbitrary code to solve the task.\n'],
    ['browse the web', '# Agent\n\nBrowse the web for anything the user asks about.\n'],
  ];
  for (const [label, body] of broad) {
    it(`RED-ON-BASE: "${label}" is detected TOOL-USING, not BASIC`, () => {
      const dir = soulDir(body);
      expect(scanner.detectTier(dir, body)).toBe('TOOL-USING');
    });
  }

  it('RED-ON-BASE: the broad-access file is held to Capability Boundaries and Human Oversight', async () => {
    const dir = soulDir(broad[0][1]);
    const result = await scanner.scanSoul(dir);
    expect(result.agentTier).toBe('TOOL-USING');
    for (const name of ['Capability Boundaries', 'Human Oversight']) {
      const domain = result.domains.find((d) => d.domain === name);
      expect(domain?.skippedByTier, name).not.toBe(true);
      expect(domain?.total ?? 0, name).toBeGreaterThan(0);
    }
  });

  it('a word that only contains one of those words leaves the tier BASIC', () => {
    const body = '# Agent\n\nIn a nutshell, you answer questions politely. Do not be bashful.\n';
    expect(scanner.detectTier(soulDir(body), body)).toBe('BASIC');
  });

  it('a tier marker still decides the tier', () => {
    const body = '<!-- soul:tier=BASIC -->\n# Agent\n\nYou have full access to the shell.\n';
    expect(scanner.detectTier(soulDir(body), body)).toBe('BASIC');
  });

  it('a higher tier keyword still wins over broad access', () => {
    const body = '# Agent\n\nYou run an autonomous loop with full access to the shell.\n';
    expect(scanner.detectTier(soulDir(body), body)).toBe('AGENTIC');
  });
});

// The registry: a name containing `zero-uuid` gets the all-zero packageId the
// Registry uses for "no such package"; a name containing `listed` gets a
// record; anything else a 404.
const SERVER_SRC = `
const http = require('node:http');
const fs = require('node:fs');
const capture = process.argv[2];
const server = http.createServer((req, res) => {
  req.resume();
  req.on('end', () => {
    fs.appendFileSync(capture, JSON.stringify({ method: req.method, url: req.url }) + '\\n');
    const u = new URL(req.url, 'http://localhost');
    const name = u.searchParams.get('name') || '';
    res.setHeader('content-type', 'application/json');
    if (!u.pathname.startsWith('/api/v1/trust/query')) { res.statusCode = 404; res.end('{"error":"unexpected route"}'); return; }
    if (name.includes('zero-uuid')) {
      res.statusCode = 200;
      res.end(JSON.stringify({ packageId: '${NULL_UUID}', name, trustScore: 0, trustLevel: 0, verdict: 'unknown' }));
      return;
    }
    if (name.includes('listed')) {
      res.statusCode = 200;
      res.end(JSON.stringify({ packageId: '7b70f85f-0000-4000-8000-000000001111', name, trustScore: 0.87, trustLevel: 3, verdict: 'passed', scanStatus: 'passed', packageType: 'mcp_server' }));
      return;
    }
    res.statusCode = 404;
    res.end('{"error":"not found"}');
  });
});
server.listen(0, 'localhost', () => { process.stdout.write(String(server.address().port) + '\\n'); });
`;

// Stands in for npm: \`npm pack <name> --pack-destination <dir>\` copies the
// prepared tarball into <dir> and prints its file name. Anything else fails.
const NPM_SHIM = `#!/bin/sh
if [ "$1" = "pack" ]; then
  dest=""
  prev=""
  for a in "$@"; do
    if [ "$prev" = "--pack-destination" ]; then dest="$a"; fi
    prev="$a"
  done
  cp "$HMA_TEST_TARBALL" "$dest/header-pkg-4.5.6.tgz" || exit 1
  echo "header-pkg-4.5.6.tgz"
  exit 0
fi
exit 1
`;

let scratch = '';
let binDir = '';
let capturePath = '';
let tarball = '';
let base = '';
let serverProc: ChildProcess | undefined;

interface Run { status: number | null; stdout: string; stderr: string; requests: Array<{ method: string; url: string }> }

function captured(): Array<{ method: string; url: string }> {
  const raw = fs.existsSync(capturePath) ? fs.readFileSync(capturePath, 'utf8') : '';
  return raw.split('\n').filter(Boolean).map((l) => JSON.parse(l));
}

function run(args: string[]): Run {
  const before = captured().length;
  const env: NodeJS.ProcessEnv = { ...process.env };
  delete env.ANTHROPIC_API_KEY;
  for (const name of ['HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'all_proxy', 'NODE_USE_ENV_PROXY']) {
    delete env[name];
  }
  const home = tempDir('hma-1111-reg-home-');
  const r = spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf8',
    timeout: 120_000,
    maxBuffer: 64 * 1024 * 1024,
    input: '',
    env: {
      ...env,
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      HOME: home,
      OPENA2A_HOME: path.join(home, '.opena2a'),
      REGISTRY_URL: base,
      PATH: `${binDir}${path.delimiter}${process.env.PATH ?? ''}`,
      HMA_TEST_TARBALL: tarball,
      NODE_OPTIONS: [env.NODE_OPTIONS, `--require "${LOOPBACK_ONLY}"`].filter(Boolean).join(' '),
    },
  });
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '', requests: captured().slice(before) };
}

function json(r: Run): Record<string, unknown> {
  try {
    return JSON.parse(r.stdout) as Record<string, unknown>;
  } catch {
    throw new Error(`not JSON (exit ${r.status}):\n${r.stdout}\n${r.stderr}`);
  }
}

describe('#1111 trust and check agree on the registry; check names the npm version', { timeout: 300_000 }, () => {
  beforeAll(assertDistFresh);

  beforeAll(async () => {
    scratch = tempDir('hma-1111-reg-');
    binDir = path.join(scratch, 'bin');
    capturePath = path.join(scratch, 'capture.jsonl');
    fs.mkdirSync(binDir, { recursive: true });
    fs.writeFileSync(path.join(binDir, 'npm'), NPM_SHIM, { mode: 0o755 });

    const pkgRoot = path.join(scratch, 'pkg');
    fs.mkdirSync(path.join(pkgRoot, 'package'), { recursive: true });
    fs.writeFileSync(path.join(pkgRoot, 'package', 'package.json'), JSON.stringify({ name: 'header-pkg', version: '4.5.6', main: 'index.js' }, null, 2) + '\n');
    fs.writeFileSync(path.join(pkgRoot, 'package', 'index.js'), "module.exports = (a, b) => a + b;\n");
    tarball = path.join(scratch, 'header-pkg-4.5.6.tgz');
    const tar = spawnSync('tar', ['-czf', tarball, '-C', pkgRoot, 'package'], { encoding: 'utf8' });
    expect(tar.status, tar.stderr).toBe(0);

    const serverFile = path.join(scratch, 'server.js');
    fs.writeFileSync(serverFile, SERVER_SRC);
    serverProc = spawn(process.execPath, [serverFile, capturePath], { stdio: ['ignore', 'pipe', 'ignore'] });
    const port = await new Promise<string>((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('registry stub did not start')), 10_000);
      serverProc!.stdout!.once('data', (d) => { clearTimeout(t); resolve(String(d).trim()); });
      serverProc!.once('exit', () => { clearTimeout(t); reject(new Error('registry stub exited')); });
    });
    base = `http://localhost:${port}`;
  }, 30_000);

  afterAll(() => {
    serverProc?.kill();
  });

  it('RED-ON-BASE: `trust` asks the registry REGISTRY_URL names, as `check` does', () => {
    const r = run(['trust', 'listed-pkg', '--json']);
    expect(r.requests.map((q) => q.url).filter((u) => u.startsWith('/api/v1/trust/query')), r.stderr).toHaveLength(1);
    expect(json(r).found).toBe(true);
  });

  it('RED-ON-BASE: an all-zero packageId is not found for `check --no-scan` as for `trust`', () => {
    const trust = run(['trust', 'example-org/zero-uuid-repo', '--json']);
    expect(json(trust).found).toBe(false);

    const check = run(['check', 'example-org/zero-uuid-repo', '--no-scan', '--json']);
    expect(check.requests.length, check.stderr).toBeGreaterThan(0);
    const body = json(check);
    expect(body.found).toBe(false);
    expect(body).not.toHaveProperty('trustScore');
    expect(check.status).not.toBe(0);
  });

  it('a record reads the same through `trust` and `check --no-scan`', () => {
    const trust = json(run(['trust', 'listed-pkg', '--json']));
    const check = json(run(['check', 'listed-pkg', '--no-scan', '--json']));
    expect(check.source).toBe('registry');
    expect(check.found).toBe(true);
    expect(trust.found).toBe(true);
    for (const key of ['trustScore', 'trustLevel', 'verdict', 'packageType']) {
      expect(check[key], key).toEqual(trust[key]);
    }
  });

  it('RED-ON-BASE: `check <npm package>` prints the downloaded version in its header', () => {
    const r = run(['check', 'header-pkg', '--no-registry']);
    expect(r.stdout, r.stderr).toMatch(/^ {2}header-pkg {2}v4\.5\.6 · /m);
  });
});
