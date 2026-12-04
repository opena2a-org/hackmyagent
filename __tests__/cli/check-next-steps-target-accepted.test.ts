/**
 * `check` of a GitHub repository or a PyPI package cites in its Next Steps a
 * target that `check` accepts, and that names the same artifact.
 *
 * Before this, both lines named the scan as its header does:
 *
 *   - a GitHub repository whose name holds a dot as `<org>/<repo>`, as in
 *     `check example-org/example.repo --nanomind`, which `check` refuses with
 *     `Invalid skill identifier: unrecognized format.` and exit 1;
 *   - a PyPI package without its prefix, as in `check example.pkg --nanomind`,
 *     which `check` refuses for the dot, and which for a name without a dot is
 *     looked up on npm, where the name belongs to another package.
 *
 * The lines now cite `https://github.com/<org>/<repo>` and the package as it
 * was typed, `pip:<name>` or `pypi:<name>`. A repository whose `<org>/<repo>`
 * `check` reads as GitHub keeps that form.
 *
 * Each case reads the cited target from the line and runs `check` on it, so
 * the test holds the cited command to what `check` takes, not to a spelling.
 * The second run must reach the same artifact as the first: the same clone
 * URL handed to git, or the same package asked of PyPI or of the Registry.
 *
 * Hermetic: `git` is a stand-in on PATH that records its arguments and writes
 * one file where the clone goes. PyPI and the Registry are one server on
 * 127.0.0.1 in this process: REGISTRY_URL names it, and a preload sends the
 * CLI's requests for https://pypi.org to it. The CLI also runs with
 * __tests__/helpers/loopback-only.cjs preloaded and with no proxy variables,
 * so nothing reaches the network. The CLI is spawned asynchronously, because
 * the server answers from this process.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn } from 'node:child_process';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { gzipSync } from 'node:zlib';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tarBytes } from '../helpers/archive-fixtures';
import { tempDir } from '../helpers/temp-dir';

// Every case reads a run of the built CLI, so a checkout that has not built
// fails here, naming the command to run, rather than skipping the suite.
beforeAll(assertDistFresh);

const LOOPBACK_ONLY = path.join(__dirname, '..', 'helpers', 'loopback-only.cjs');

// Stands in for a git whose clone succeeds: it appends its arguments to the
// file $HMA_TEST_GIT_LOG names, and the last argument, where the clone goes,
// gets one file.
const GIT_CLONES = `#!/bin/sh
printf '%s\\n' "$*" >> "$HMA_TEST_GIT_LOG"
for dest; do :; done
mkdir -p "$dest" && printf '# Example repository\\n' > "$dest/README.md"
`;

// Sends a request the CLI makes for https://pypi.org to the server of this
// test, and leaves every other request as it is.
const PYPI_TO_TEST_SERVER = `'use strict';
const realFetch = globalThis.fetch;
const PYPI = 'https://pypi.org';
globalThis.fetch = function (input, init) {
  if (typeof input === 'string' && input.startsWith(PYPI + '/')) {
    return realFetch.call(this, process.env.HMA_TEST_PYPI_BASE + input.slice(PYPI.length), init);
  }
  return realFetch.call(this, input, init);
};
`;

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
  /** The argument lines the git stand-in recorded during this run. */
  git: string[];
  /** The paths, with their queries, this run asked of the server. */
  asked: string[];
}

let scratch = '';
let binDir = '';
let pypiPreload = '';
let server: Server;
let base = '';
let runs = 0;
const requests: string[] = [];

/** One sdist: `<name>-1.0.0/README.md` under the prefix `check` strips. */
function sdist(name: string): Buffer {
  return gzipSync(tarBytes([
    { name: `${name}-1.0.0/`, kind: 'directory' },
    { name: `${name}-1.0.0/README.md`, kind: 'file', data: Buffer.from('# Example package\n') },
  ]));
}

function run(args: string[]): Promise<Run> {
  const dir = path.join(scratch, `run-${runs++}`);
  const home = path.join(dir, 'home');
  const opena2aHome = path.join(dir, 'opena2a');
  const gitLog = path.join(dir, 'git.log');
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(opena2aHome, { recursive: true });

  const env: NodeJS.ProcessEnv = { ...process.env };
  delete env.ANTHROPIC_API_KEY; // no hosted analysis: the run stays local
  delete env.HMA_CLI_PREFIX; // citations read `hackmyagent ...`
  // A proxy on loopback would carry a request on to the network.
  for (const name of ['HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'all_proxy', 'NODE_USE_ENV_PROXY', 'NO_PROXY', 'no_proxy']) {
    delete env[name];
  }
  const firstRequest = requests.length;
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [CLI, 'check', ...args], {
      cwd: dir,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: {
        ...env,
        NO_COLOR: '1',
        OPENA2A_TELEMETRY: 'off',
        REGISTRY_URL: base,
        HMA_TEST_PYPI_BASE: base,
        HMA_TEST_GIT_LOG: gitLog,
        HOME: home,
        OPENA2A_HOME: opena2aHome,
        PATH: `${binDir}${path.delimiter}${process.env.PATH ?? ''}`,
        NODE_OPTIONS: [env.NODE_OPTIONS, `--require "${LOOPBACK_ONLY}"`, `--require "${pypiPreload}"`].filter(Boolean).join(' '),
      },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += String(d); });
    child.stderr.on('data', (d) => { stderr += String(d); });
    const killer = setTimeout(() => child.kill('SIGKILL'), 120_000);
    child.on('close', (status) => {
      clearTimeout(killer);
      const git = fs.existsSync(gitLog) ? fs.readFileSync(gitLog, 'utf8').split('\n').filter(Boolean) : [];
      // The cases run one after another, so every request since this run
      // started is this run's.
      resolve({ status, stdout, stderr, git, asked: requests.slice(firstRequest) });
    });
  });
}

/** The target of the `check ... --nanomind` command on the `AI analysis:` line, or null. */
function aiAnalysisTarget(stdout: string): string | null {
  const m = /AI analysis:\s+hackmyagent check (\S+) --nanomind/.exec(stdout);
  return m ? m[1] : null;
}

/** The target of the `check ...` command on the `Fresh scan` line, or null. */
function freshScanTarget(stdout: string): string | null {
  const m = /Fresh scan\s+hackmyagent check (\S+)/.exec(stdout);
  return m ? m[1] : null;
}

/** The URLs the git stand-in was asked to clone. */
function cloned(r: Run): string[] {
  return r.git.flatMap((line) => line.split(' ').filter((word) => word.startsWith('https://')));
}

beforeAll(async () => {
  // Removed when this file finishes, after the afterAll below stops the server.
  scratch = tempDir('hma-next-steps-accepted-');
  binDir = path.join(scratch, 'bin');
  fs.mkdirSync(binDir, { recursive: true });
  fs.writeFileSync(path.join(binDir, 'git'), GIT_CLONES, { mode: 0o755 });
  pypiPreload = path.join(scratch, 'pypi-to-test-server.cjs');
  fs.writeFileSync(pypiPreload, PYPI_TO_TEST_SERVER);

  // PyPI and the Registry in one. PyPI has every package it is asked for, as
  // one sdist. The Registry holds a record for every name it is asked about,
  // under the name it was asked: a PyPI package without its prefix, a GitHub
  // repository as `<org>/<repo>`.
  server = createServer((req, res) => {
    requests.push(req.url ?? '');
    const url = new URL(req.url ?? '/', base);
    const json = (status: number, body: unknown): void => {
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(body));
    };
    const meta = /^\/pypi\/([^/]+)\/json$/.exec(url.pathname);
    const file = /^\/files\/([^/]+)-1\.0\.0\.tar\.gz$/.exec(url.pathname);
    if (meta) {
      const name = decodeURIComponent(meta[1]);
      const filename = `${name}-1.0.0.tar.gz`;
      json(200, {
        info: { name, version: '1.0.0', summary: 'An example package' },
        urls: [{ packagetype: 'sdist', filename, url: `${base}/files/${encodeURIComponent(filename)}` }],
      });
    } else if (file) {
      const body = sdist(decodeURIComponent(file[1]));
      res.writeHead(200, { 'content-type': 'application/gzip', 'content-length': body.length });
      res.end(body);
    } else if (url.pathname.startsWith('/api/v1/trust/query')) {
      json(200, {
        packageId: '7b70f85f-0000-4000-8000-000000000956',
        name: url.searchParams.get('name') ?? 'unknown',
        trustScore: 40,
        trustLevel: 1,
        verdict: 'warning',
        scanStatus: 'warnings',
        packageType: 'library',
      });
    } else {
      json(404, { error: 'unexpected route' });
    }
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

describe('check of a GitHub repository: the AI analysis line cites a target check accepts', () => {
  const cases = [
    {
      kind: 'the URL of a repository with a dot in its name',
      typed: 'https://github.com/example-org/example.repo',
      cited: 'https://github.com/example-org/example.repo',
      clone: 'https://github.com/example-org/example.repo.git',
    },
    {
      kind: 'the `.git` URL of a repository with a dot in its name',
      typed: 'https://github.com/example-org/example.repo.git',
      cited: 'https://github.com/example-org/example.repo',
      clone: 'https://github.com/example-org/example.repo.git',
    },
    {
      kind: 'the URL of a repository whose name ends in `.git`',
      typed: 'https://github.com/example-org/example.git.git',
      cited: 'https://github.com/example-org/example.git.git',
      clone: 'https://github.com/example-org/example.git.git',
    },
    {
      kind: 'the URL of a repository without a dot in its name',
      typed: 'https://github.com/example-org/example-repo',
      cited: 'example-org/example-repo',
      clone: 'https://github.com/example-org/example-repo.git',
    },
    {
      kind: 'the `<org>/<repo>` of a repository without a dot in its name',
      typed: 'example-org/example-repo',
      cited: 'example-org/example-repo',
      clone: 'https://github.com/example-org/example-repo.git',
    },
  ];
  for (const c of cases) {
    it(`cites ${c.cited} for ${c.kind}, and check clones the same repository from it`, async () => {
      const first = await run([c.typed, '--offline']);
      expect(first.stderr).not.toContain('Invalid skill identifier');
      expect(first.stdout).toContain('Next Steps');
      expect(cloned(first), first.stdout + first.stderr).toEqual([c.clone]);
      expect(aiAnalysisTarget(first.stdout), first.stdout + first.stderr).toBe(c.cited);

      const rerun = await run([c.cited, '--offline']);
      expect(rerun.stderr).not.toContain('Invalid skill identifier');
      expect(rerun.status, rerun.stdout + rerun.stderr).toBe(first.status);
      expect(cloned(rerun), rerun.stdout + rerun.stderr).toEqual([c.clone]);
      expect(aiAnalysisTarget(rerun.stdout), rerun.stdout + rerun.stderr).toBe(c.cited);
    }, 300_000);
  }

  it('check refuses the `<org>/<repo>` of a repository with a dot in its name, which the line used to cite', async () => {
    const r = await run(['example-org/example.repo', '--offline']);
    expect(r.stderr).toContain('Invalid skill identifier');
    expect(r.status).toBe(1);
    expect(r.git).toEqual([]);
  }, 120_000);
});

describe('check of a PyPI package: the AI analysis line cites a target check accepts', () => {
  const cases = [
    { kind: 'a package with a dot in its name', typed: 'pip:example.pkg', name: 'example.pkg' },
    { kind: 'a package without a dot in its name', typed: 'pip:example-pkg', name: 'example-pkg' },
    { kind: 'a package typed with `pypi:`', typed: 'pypi:example-pkg', name: 'example-pkg' },
  ];
  for (const c of cases) {
    it(`cites ${c.typed} for ${c.kind}, and check downloads the same package from PyPI`, async () => {
      const fromPyPi = [`/pypi/${c.name}/json`, `/files/${c.name}-1.0.0.tar.gz`];
      const first = await run([c.typed, '--offline']);
      expect(first.stderr).not.toContain('Invalid skill identifier');
      expect(first.stdout).toContain('Next Steps');
      expect(first.asked, first.stdout + first.stderr).toEqual(fromPyPi);
      expect(aiAnalysisTarget(first.stdout), first.stdout + first.stderr).toBe(c.typed);

      const rerun = await run([aiAnalysisTarget(first.stdout)!, '--offline']);
      expect(rerun.stderr).not.toContain('Invalid skill identifier');
      expect(rerun.status, rerun.stdout + rerun.stderr).toBe(first.status);
      expect(rerun.asked, rerun.stdout + rerun.stderr).toEqual(fromPyPi);
      expect(aiAnalysisTarget(rerun.stdout), rerun.stdout + rerun.stderr).toBe(c.typed);
    }, 300_000);
  }
});

describe('check --no-scan with a Registry record: the Fresh scan line cites a target check accepts', () => {
  const cases = [
    { kind: 'a PyPI package with a dot in its name', typed: 'pip:example.pkg', cited: 'pip:example.pkg', record: 'example.pkg' },
    { kind: 'a PyPI package without a dot in its name', typed: 'pip:example-pkg', cited: 'pip:example-pkg', record: 'example-pkg' },
    { kind: 'a PyPI package typed with `pypi:`', typed: 'pypi:example-pkg', cited: 'pypi:example-pkg', record: 'example-pkg' },
    { kind: 'a GitHub repository with a dot in its name', typed: 'https://github.com/example-org/example.repo', cited: 'https://github.com/example-org/example.repo', record: 'example-org/example.repo' },
    { kind: 'a GitHub repository without a dot in its name', typed: 'example-org/example-repo', cited: 'example-org/example-repo', record: 'example-org/example-repo' },
  ];
  for (const c of cases) {
    it(`cites ${c.cited} for ${c.kind}, and check reads the same record from it`, async () => {
      const first = await run([c.typed, '--no-scan']);
      expect(first.stderr).not.toContain('Invalid skill identifier');
      expect(first.status, first.stdout + first.stderr).toBe(0);
      expect(first.stdout).toContain('Next Steps');
      expect(first.asked.map((u) => new URL(u, base).searchParams.get('name'))).toEqual([c.record]);
      expect(freshScanTarget(first.stdout), first.stdout + first.stderr).toBe(c.cited);

      const rerun = await run([c.cited, '--no-scan']);
      expect(rerun.stderr).not.toContain('Invalid skill identifier');
      expect(rerun.status, rerun.stdout + rerun.stderr).toBe(0);
      expect(rerun.asked.map((u) => new URL(u, base).searchParams.get('name'))).toEqual([c.record]);
      expect(freshScanTarget(rerun.stdout), rerun.stdout + rerun.stderr).toBe(c.cited);
    }, 120_000);
  }

  it('check refuses the name of a PyPI package with a dot in it when the prefix is left off, as the line used to cite it', async () => {
    const r = await run(['example.pkg', '--no-scan']);
    expect(r.stderr).toContain('Invalid skill identifier');
    expect(r.status).toBe(1);
    expect(r.asked).toEqual([]);
  }, 120_000);
});
