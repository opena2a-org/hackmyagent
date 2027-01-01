/**
 * `check <target> --json` writes one document on stdout when the target could
 * not be fetched.
 *
 * Before: an `npm pack` that failed for a reason other than "not found", a
 * clone that timed out or failed another way, and a PyPI metadata answer other
 * than 404 each wrote to stderr alone. stdout was empty, so a consumer that
 * parses it failed on the empty text and could not tell "could not be reached"
 * from a crash. Now each writes the document a PyPI request that throws
 * already wrote, with `name`, `ecosystem` and `error` beside it:
 * `coverage.reason` is `target-unreachable`, and there is no `found` member,
 * because the run does not know whether the target exists.
 *
 * Also held here: whether npm does not have a package is read from npm's own
 * code line (`npm error code E404`), not from `404` anywhere in the error
 * message. The message starts with the command line, so a package whose name
 * holds `404` read as "not found" when the registry could not be reached.
 *
 * Hermetic: `npm` and `git` are stand-ins on PATH that write the tool's own
 * lines, PyPI's answer comes from a preload this file writes into its temp
 * folder, REGISTRY_URL and npm's own registry setting point at a closed
 * loopback port, and __tests__/helpers/loopback-only.cjs refuses every
 * connection that is not loopback. The one table of npm's code line forms
 * also runs the npm on PATH, against a registry this file starts on loopback
 * that answers 404 to everything; REGISTRY_URL stays on the closed port.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import * as fs from 'node:fs';
import * as net from 'node:net';
import type { AddressInfo } from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { FETCH_SOURCES, fetchFailureCause, npmErrorCode, readNpmFailure } from '../../src/check/fetch-failure';

// Every spawned case reads a run of the built CLI, so a checkout that has not
// built fails here, naming the command to run, rather than skipping the suite.
beforeAll(assertDistFresh);

const LOOPBACK_ONLY = path.join(__dirname, '..', 'helpers', 'loopback-only.cjs');
const EXIT_UNMEASURED = 2;

/** Absolute path of the real tool, read before a stand-in goes on PATH. */
function resolveReal(tool: string): string {
  const res = spawnSync('sh', ['-c', `command -v ${tool}`], { encoding: 'utf8' });
  const found = (res.stdout || '').trim();
  if (!found) throw new Error(`${tool} is not on PATH; this suite needs it to hand other subcommands on`);
  return found;
}

/** A port on loopback that nothing listens on. */
async function closedPort(): Promise<number> {
  const probe = net.createServer();
  await new Promise<void>((resolve) => probe.listen(0, '127.0.0.1', resolve));
  const port = (probe.address() as AddressInfo).port;
  await new Promise<void>((resolve) => probe.close(() => resolve()));
  return port;
}

// --- Stand-ins ---------------------------------------------------------------
//
// Each answers one subcommand (`pack`, `clone`) with the tool's own lines and
// hands every other subcommand to the real tool. Each appends its arguments to
// `invocations.log` beside itself, so a case can show that the stand-in served
// the call. `$name`, `$1`, `$@` are shell expansions: only `${` interpolates in
// a template literal.

const RECORD_CALL = `printf '%s\\n' "$*" >> "$(dirname "$0")/invocations.log"`;

/** npm's lines for a registry that refused the connection (npm 11). */
const npmPackRefused = (realNpm: string) => `#!/bin/sh
${RECORD_CALL}
if [ "$1" = "pack" ]; then
  name="$2"
  cat >&2 <<EOF
npm error code ECONNREFUSED
npm error syscall connect
npm error errno ECONNREFUSED
npm error FetchError: request to https://registry.npmjs.org/$name failed, reason: connect ECONNREFUSED 127.0.0.1:443
npm error     at ClientRequest.<anonymous> (/opt/homebrew/lib/node_modules/npm/node_modules/minipass-fetch/lib/index.js:130:14)
npm error     at ClientRequest.emit (node:events:514:20) {
npm error   code: 'ECONNREFUSED',
npm error   errno: 'ECONNREFUSED',
npm error   syscall: 'connect',
npm error   address: '127.0.0.1',
npm error   port: 443,
npm error   type: 'system'
npm error }
npm error
npm error If you are behind a proxy, please make sure that the 'proxy' config is set properly.  See: 'npm help config'
npm error A complete log of this run can be found in: $HOME/.npm/_logs/2027-01-01T00_00_00_000Z-debug-0.log
EOF
  exit 1
fi
exec ${realNpm} "$@"
`;

/** npm's lines for a package the registry does not have. */
const npmPackNotFound = (realNpm: string) => `#!/bin/sh
${RECORD_CALL}
if [ "$1" = "pack" ]; then
  name="$2"
  cat >&2 <<EOF
npm error code E404
npm error 404 Not Found - GET https://registry.npmjs.org/$name - Not found
npm error 404
npm error 404  '$name@*' is not in this registry.
EOF
  exit 1
fi
exec ${realNpm} "$@"
`;

/** git's lines for a host that refused the connection. */
const gitCloneRefused = (realGit: string) => `#!/bin/sh
${RECORD_CALL}
if [ "$1" = "clone" ]; then
  for arg in "$@"; do
    case "$arg" in https://*) url="$arg" ;; esac
    dest="$arg"
  done
  printf "Cloning into '%s'...\\n" "$dest" >&2
  printf "fatal: unable to access '%s/': Failed to connect to github.com port 443 after 0 ms: Couldn't connect to server\\n" "$url" >&2
  exit 1
fi
exec ${realGit} "$@"
`;

/** git's lines for a connection it gave up on. */
const gitCloneTimeout = (realGit: string) => `#!/bin/sh
${RECORD_CALL}
if [ "$1" = "clone" ]; then
  for arg in "$@"; do
    case "$arg" in https://*) url="$arg" ;; esac
    dest="$arg"
  done
  printf "Cloning into '%s'...\\n" "$dest" >&2
  printf "fatal: unable to access '%s/': Failed to connect to github.com port 443 after 75002 ms: Timeout was reached\\n" "$url" >&2
  exit 1
fi
exec ${realGit} "$@"
`;

/**
 * Replaces the child's `fetch` for the PyPI host: every request to it is
 * appended to `log` and answered with `status`. Any other request goes to the
 * real `fetch`, which loopback-only.cjs keeps on this machine.
 */
const pypiAnswers = (status: number, log: string) => `'use strict';
const fs = require('node:fs');
const realFetch = globalThis.fetch;
globalThis.fetch = function (input, init) {
  let url;
  try {
    url = new URL(typeof input === 'string' ? input : (input && input.url) || String(input));
  } catch {
    return realFetch.call(this, input, init);
  }
  if (url.host !== 'pypi.org') return realFetch.call(this, input, init);
  fs.appendFileSync(${JSON.stringify(log)}, url.href + '\\n');
  return Promise.resolve(new Response('upstream unavailable', { status: ${status}, headers: { 'content-type': 'text/plain' } }));
};
`;

// --- Runs --------------------------------------------------------------------

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
  /** What the stand-in on PATH was called with, one line per call. */
  standInCalls: string;
  /** Every folder the run was given: none of them may reach the document. */
  folders: string[];
}

let scratch = '';
let deadRegistry = '';
let realNpm = '';
let realGit = '';

function prepareRun(
  label: string,
  args: string[],
  standIn?: { tool: 'npm' | 'git'; script: string },
  preloads: string[] = [],
  // Set after everything below; a name given as `undefined` is left out of the child's environment.
  extraEnv: NodeJS.ProcessEnv = {},
): { argv: string[]; options: { encoding: 'utf8'; timeout: number; maxBuffer: number; env: NodeJS.ProcessEnv }; finish: (r: { status: number | null; stdout: string; stderr: string }) => Run } {
  const dir = path.join(scratch, label);
  const bin = path.join(dir, 'bin');
  const home = path.join(dir, 'home');
  const opena2aHome = path.join(dir, 'opena2a');
  const tmp = path.join(dir, 'tmp');
  for (const d of [bin, home, opena2aHome, tmp]) fs.mkdirSync(d, { recursive: true });
  if (standIn) fs.writeFileSync(path.join(bin, standIn.tool), standIn.script, { mode: 0o755 });

  const env: NodeJS.ProcessEnv = { ...process.env };
  delete env.ANTHROPIC_API_KEY; // no hosted analysis: the run stays local
  // A proxy on loopback would carry a request on to the network.
  for (const name of ['HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'all_proxy', 'NODE_USE_ENV_PROXY']) {
    delete env[name];
  }
  const options = {
    encoding: 'utf8' as const,
    timeout: 120_000,
    maxBuffer: 64 * 1024 * 1024,
    env: {
      ...env,
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      HOME: home,
      OPENA2A_HOME: opena2aHome,
      TMPDIR: tmp,
      REGISTRY_URL: deadRegistry,
      // A subcommand handed on to the real npm stays on this machine too.
      npm_config_registry: deadRegistry,
      npm_config_update_notifier: 'false',
      npm_config_fetch_retries: '0',
      GIT_TERMINAL_PROMPT: '0',
      PATH: `${bin}${path.delimiter}${process.env.PATH ?? ''}`,
      NODE_OPTIONS: [env.NODE_OPTIONS, ...[LOOPBACK_ONLY, ...preloads].map((file) => `--require "${file}"`)].filter(Boolean).join(' '),
      ...extraEnv,
    },
  };
  const finish = (r: { status: number | null; stdout: string; stderr: string }): Run => {
    const log = path.join(bin, 'invocations.log');
    return {
      status: r.status,
      stdout: r.stdout ?? '',
      stderr: r.stderr ?? '',
      standInCalls: fs.existsSync(log) ? fs.readFileSync(log, 'utf8') : '',
      folders: [dir, os.tmpdir(), fs.realpathSync(os.tmpdir())],
    };
  };
  return { argv: [CLI, 'check', ...args], options, finish };
}

function run(
  label: string,
  args: string[],
  standIn?: { tool: 'npm' | 'git'; script: string },
  preloads: string[] = [],
  // Set after everything else; a name given as `undefined` is left out of the child's environment.
  extraEnv: NodeJS.ProcessEnv = {},
): Run {
  const { argv, options, finish } = prepareRun(label, args, standIn, preloads, extraEnv);
  return finish(spawnSync(process.execPath, argv, options));
}

/**
 * `run` without blocking this process, so that several runs can be under way
 * at once: the same command, environment, time limit and result.
 */
function runAside(
  label: string,
  args: string[],
  standIn?: { tool: 'npm' | 'git'; script: string },
  extraEnv: NodeJS.ProcessEnv = {},
): Promise<Run> {
  const { argv, options, finish } = prepareRun(label, args, standIn, [], extraEnv);
  return new Promise<Run>((resolve, reject) => {
    const child = spawn(process.execPath, argv, { env: options.env, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout!.setEncoding('utf8').on('data', (chunk: string) => { stdout += chunk; });
    child.stderr!.setEncoding('utf8').on('data', (chunk: string) => { stderr += chunk; });
    const limit = setTimeout(() => child.kill(), options.timeout);
    child.on('error', (err) => { clearTimeout(limit); reject(err); });
    child.on('close', (status) => { clearTimeout(limit); resolve(finish({ status, stdout, stderr })); });
  });
}

/** stdout as ONE JSON document: the whole of it parses, not a part of it. */
function onlyDocument(r: Run): Record<string, any> {
  expect(r.stdout.trim(), `stdout is empty; stderr: ${r.stderr}`).not.toBe('');
  return JSON.parse(r.stdout) as Record<string, any>;
}

/** The document every fetch failure writes, whatever the ecosystem. */
function expectFetchFailedDocument(
  r: Run,
  want: { name: string; type: string; ecosystem: string; error: string; detail: string },
): void {
  expect(r.status, r.stderr).toBe(EXIT_UNMEASURED);
  const doc = onlyDocument(r);
  expect(typeof doc.hackmyagentVersion).toBe('string');
  expect(doc.target).toBe(want.name);
  expect(doc.type).toBe(want.type);
  expect(doc.name).toBe(want.name);
  expect(doc.ecosystem).toBe(want.ecosystem);
  expect(doc.coverage.measured).toBe(false);
  expect(doc.coverage.examined).toBe(0);
  expect(typeof doc.coverage.unit).toBe('string');
  expect(doc.coverage.reason).toBe('target-unreachable');
  expect(doc.coverage.detail).toBe(want.detail);
  // The run does not know whether the target exists, so it does not say.
  expect(doc).not.toHaveProperty('found');
  expect(doc).not.toHaveProperty('risk');
  expect(doc.error).toBe(want.error);
  // The raw message holds the folder the download went to; the document holds
  // no folder of this run and nothing shaped like an absolute path.
  for (const folder of r.folders) expect(doc.error).not.toContain(folder);
  expect(doc.error).not.toContain('hma-check');
  expect(doc.error).not.toContain('Command failed');
  expect(doc.error).not.toMatch(/(^|[\s'"(])\/[^\s/]+\//);
  expect(doc.error).not.toMatch(/[A-Za-z]:\\/);
}

beforeAll(async () => {
  // Removed when this file finishes.
  scratch = tempDir('hma-check-json-fetch-failed-');
  deadRegistry = `http://127.0.0.1:${await closedPort()}`;
  realNpm = resolveReal('npm');
  realGit = resolveReal('git');
});

describe('check <npm package> --json when `npm pack` could not reach the registry', { timeout: 180_000 }, () => {
  it('(a) writes one document: unmeasured, target-unreachable, no `found`, no path in `error`, exit 2', () => {
    const name = 'zzz-nope-abc123-xyz-hma';
    const r = run('npm-refused', [name, '--json'], { tool: 'npm', script: npmPackRefused(realNpm) });

    expect(r.standInCalls, r.stderr).toContain(`pack ${name}`);
    expectFetchFailedDocument(r, {
      name,
      type: 'npm-package',
      ecosystem: 'npm',
      error: `Package "${name}" could not be fetched from npm: the registry could not be reached.`,
      detail: `${name} could not be fetched from npm, so nothing was scanned.`,
    });
    // The raw message is still on stderr, as before.
    expect(r.stderr).toContain(`Error: Command failed: npm pack ${name} --pack-destination`);
    expect(r.stderr).toContain('npm error code ECONNREFUSED');
  });

  it('(b) a package name that holds the digits 404 is unreachable, not "not found"', () => {
    const name = 'zzz-nope-404-xyz-hma';
    const r = run('npm-refused-404-name', [name, '--json'], { tool: 'npm', script: npmPackRefused(realNpm) });

    expect(r.standInCalls, r.stderr).toContain(`pack ${name}`);
    expectFetchFailedDocument(r, {
      name,
      type: 'npm-package',
      ecosystem: 'npm',
      error: `Package "${name}" could not be fetched from npm: the registry could not be reached.`,
      detail: `${name} could not be fetched from npm, so nothing was scanned.`,
    });
  });

  it('(c) npm\'s own E404 lines still give the not-found document', () => {
    const name = 'zzz-nope-abc123-xyz-hma';
    const r = run('npm-e404', [name, '--json'], { tool: 'npm', script: npmPackNotFound(realNpm) });

    expect(r.standInCalls, r.stderr).toContain(`pack ${name}`);
    expect(r.status, r.stderr).toBe(EXIT_UNMEASURED);
    const doc = onlyDocument(r);
    expect(doc.name).toBe(name);
    expect(doc.found).toBe(false);
    expect(doc.ecosystem).toBe('npm');
    expect(doc.error).toBe(`Package "${name}" not found on npm.`);
    expect(doc.errorHint).toBe(`Verify the URL: https://www.npmjs.com/package/${name}`);
    expect(doc.coverage.measured).toBe(false);
    expect(doc.coverage.examined).toBe(0);
    expect(doc.coverage.reason).toBe('target-not-found');
  });

  it('without --json the run prints what it printed before: nothing on stdout, the raw error on stderr, exit 2', () => {
    const name = 'zzz-nope-abc123-xyz-hma';
    const r = run('npm-refused-text', [name, '--ci'], { tool: 'npm', script: npmPackRefused(realNpm) });

    expect(r.standInCalls, r.stderr).toContain(`pack ${name}`);
    expect(r.status, r.stderr).toBe(EXIT_UNMEASURED);
    expect(r.stdout).toBe('');
    expect(r.stderr).toContain(`Error: Command failed: npm pack ${name} --pack-destination`);
    expect(r.stderr).not.toContain('could not be fetched');
  });
});

describe('check <GitHub repository> --json when the clone did not happen', { timeout: 180_000 }, () => {
  const name = 'example-org/example-repo';

  it('(d) a refused connection writes the document with ecosystem github', () => {
    const r = run('git-refused', [name, '--json'], { tool: 'git', script: gitCloneRefused(realGit) });

    expect(r.standInCalls, r.stderr).toContain('clone --depth 1 --single-branch https://github.com/example-org/example-repo.git');
    expectFetchFailedDocument(r, {
      name,
      type: 'github-repo',
      ecosystem: 'github',
      error: `Repository "${name}" could not be fetched from GitHub: GitHub could not be reached.`,
      detail: `${name} could not be fetched from GitHub, so nothing was scanned.`,
    });
    // The raw message is still on stderr, as before.
    expect(r.stderr).toContain('Error: Command failed: git clone --depth 1 --single-branch');
    expect(r.stderr).toContain("Couldn't connect to server");
  });

  it('(d) a clone whose lines say `Timeout was reached` writes the same document, and the same stderr lines as before', () => {
    const r = run('git-timeout', [name, '--json'], { tool: 'git', script: gitCloneTimeout(realGit) });

    expect(r.standInCalls, r.stderr).toContain('clone --depth 1 --single-branch https://github.com/example-org/example-repo.git');
    expectFetchFailedDocument(r, {
      name,
      type: 'github-repo',
      ecosystem: 'github',
      error: `Repository "${name}" could not be fetched from GitHub: the connection timed out.`,
      detail: `${name} could not be fetched from GitHub, so nothing was scanned.`,
    });
    expect(r.stderr).toContain(`Error: Cloning "${name}" timed out (120s). The repo may be too large.`);
    expect(r.stderr).toContain('Try cloning manually and scanning the local path:');
  });
});

describe('check pip:<package> --json when PyPI could not serve the package', { timeout: 180_000 }, () => {
  const name = 'zzz-nope-abc123-xyz-hma';

  it('(e) a metadata status other than 404 writes the document with ecosystem pypi', () => {
    const dir = path.join(scratch, 'pypi-503-preload');
    fs.mkdirSync(dir, { recursive: true });
    const log = path.join(dir, 'pypi-requests.log');
    const preload = path.join(dir, 'pypi-answers-503.cjs');
    fs.writeFileSync(preload, pypiAnswers(503, log));

    const r = run('pypi-503', [`pip:${name}`, '--json'], undefined, [preload]);

    // The preload answered the metadata request: the 503 is the one under test.
    expect(fs.existsSync(log) ? fs.readFileSync(log, 'utf8') : '', r.stderr).toContain(`https://pypi.org/pypi/${name}/json`);
    expectFetchFailedDocument(r, {
      name,
      type: 'pypi-package',
      ecosystem: 'pypi',
      error: `Package "${name}" could not be fetched from PyPI: PyPI answered 503.`,
      detail: `${name} could not be fetched from PyPI, so nothing was scanned.`,
    });
    // The line on stderr is the one printed before.
    expect(r.stderr).toContain(`Error: PyPI API returned 503 for "${name}".`);
  });

  it('a 404 from PyPI still gives the not-found document', () => {
    const dir = path.join(scratch, 'pypi-404-preload');
    fs.mkdirSync(dir, { recursive: true });
    const log = path.join(dir, 'pypi-requests.log');
    const preload = path.join(dir, 'pypi-answers-404.cjs');
    fs.writeFileSync(preload, pypiAnswers(404, log));

    const r = run('pypi-404', [`pip:${name}`, '--json'], undefined, [preload]);

    expect(fs.existsSync(log) ? fs.readFileSync(log, 'utf8') : '', r.stderr).toContain(`https://pypi.org/pypi/${name}/json`);
    expect(r.status, r.stderr).toBe(EXIT_UNMEASURED);
    const doc = onlyDocument(r);
    expect(doc.name).toBe(name);
    expect(doc.found).toBe(false);
    expect(doc.ecosystem).toBe('pypi');
    expect(doc.error).toBe(`Package "${name}" not found on PyPI.`);
    expect(doc.coverage.reason).toBe('target-not-found');
  });

  it('a request that throws keeps its four members and gains name, ecosystem and error', () => {
    // No preload answers for PyPI here: loopback-only.cjs refuses the
    // connection, so the request itself throws.
    const r = run('pypi-refused', [`pip:${name}`, '--json']);

    expectFetchFailedDocument(r, {
      name,
      type: 'pypi-package',
      ecosystem: 'pypi',
      error: `Package "${name}" could not be fetched from PyPI: PyPI could not be reached.`,
      detail: `${name} could not be fetched from PyPI, so nothing was scanned.`,
    });
    expect(r.stderr).toContain(`Error scanning PyPI package "${name}": fetch failed`);
  });
});

// --- Every form npm prints its code line in -----------------------------------
//
// npm writes each of its lines as a heading, a level and a title (`#writeLog`
// in its lib/utils/display.js; npmlog on npm 10.5 and older), and colours each
// of the three when its `color` setting is `always`, on a pipe too. The
// heading is its `heading` setting. So the code line of a package npm does not
// have is printed in the forms of the table below, and `check` has to read
// "not found" from every one of them: the not-found document, the not-found
// block without `--json`, and, for the one scoped name the built-in list of
// revoked skills holds, the CRITICAL report.
//
// The rows are not written by hand. A `live` row runs the npm on PATH against
// a registry on loopback that answers 404 to everything, under the row's
// settings. A `recorded` row holds what the named npm releases printed for the
// same request under the same settings (`npm pack <name> --pack-destination
// <folder>`, stderr as written to a pipe), with the registry's address, the
// package name and the folder of npm's log file replaced and nothing else
// changed; a stand-in prints it for `pack`. Each row's stand-in keeps what
// `pack` printed, and the case fails on a code line the table does not list.

const NOT_ON_NPM = 'zzz-nope-abc123-xyz-hma';
/** The one name the built-in list of revoked skills holds (src/checker/check-skill.ts). */
const REVOKED_SCOPED = '@malicious/bad-skill';
const ESC = '\u001b';

interface CodeLineForm {
  from: 'live' | 'recorded';
  /** Which npm printed the lines. */
  printedBy: string;
  /** npm's settings for the run; none means npm's defaults. */
  settings: { color?: 'always'; heading?: string };
  /** Where npm reads the settings from; the environment when not said. */
  settingsIn?: 'npmrc';
  /** A recorded row: the stderr of the failed `npm pack`. */
  stderr?: string;
}

const CODE_LINE_FORMS: CodeLineForm[] = [
  { from: 'live', printedBy: 'the npm on PATH', settings: {} },
  { from: 'live', printedBy: 'the npm on PATH', settings: { color: 'always' } },
  { from: 'live', printedBy: 'the npm on PATH', settings: { heading: 'corp tool' } },
  { from: 'live', printedBy: 'the npm on PATH', settings: { color: 'always', heading: 'corp tool' } },
  { from: 'live', printedBy: 'the npm on PATH', settings: { color: 'always', heading: 'corp tool' }, settingsIn: 'npmrc' },
  { from: 'recorded', printedBy: "npm 10.9.2", settings: {}, stderr: "npm error code E404\nnpm error 404 Not Found - GET https://registry.npmjs.org/<NAME> - Not found\nnpm error 404\nnpm error 404  '<NAME>@*' is not in this registry.\nnpm error 404\nnpm error 404 Note that you can also install from a\nnpm error 404 tarball, folder, http url, or git url.\nnpm error A complete log of this run can be found in: <LOGS>/2027-01-01T00_00_00_000Z-debug-0.log\n" },
  { from: 'recorded', printedBy: "npm 10.9.2", settings: {color: 'always'}, stderr: "\u001b[1mnpm\u001b[22m \u001b[31merror\u001b[39m \u001b[94mcode\u001b[39m E404\n\u001b[1mnpm\u001b[22m \u001b[31merror\u001b[39m \u001b[94m404\u001b[39m Not Found - GET https://registry.npmjs.org/<NAME> - Not found\n\u001b[1mnpm\u001b[22m \u001b[31merror\u001b[39m \u001b[94m404\u001b[39m\n\u001b[1mnpm\u001b[22m \u001b[31merror\u001b[39m \u001b[94m404\u001b[39m  '<NAME>@*' is not in this registry.\n\u001b[1mnpm\u001b[22m \u001b[31merror\u001b[39m \u001b[94m404\u001b[39m\n\u001b[1mnpm\u001b[22m \u001b[31merror\u001b[39m \u001b[94m404\u001b[39m Note that you can also install from a\n\u001b[1mnpm\u001b[22m \u001b[31merror\u001b[39m \u001b[94m404\u001b[39m tarball, folder, http url, or git url.\n\u001b[1mnpm\u001b[22m \u001b[31merror\u001b[39m A complete log of this run can be found in: <LOGS>/2027-01-01T00_00_00_000Z-debug-0.log\n" },
  { from: 'recorded', printedBy: "npm 10.9.2", settings: {heading: 'corp tool'}, stderr: "corp tool error code E404\ncorp tool error 404 Not Found - GET https://registry.npmjs.org/<NAME> - Not found\ncorp tool error 404\ncorp tool error 404  '<NAME>@*' is not in this registry.\ncorp tool error 404\ncorp tool error 404 Note that you can also install from a\ncorp tool error 404 tarball, folder, http url, or git url.\ncorp tool error A complete log of this run can be found in: <LOGS>/2027-01-01T00_00_00_000Z-debug-0.log\n" },
  { from: 'recorded', printedBy: "npm 10.9.2", settings: {color: 'always', heading: 'corp tool'}, stderr: "\u001b[1mcorp tool\u001b[22m \u001b[31merror\u001b[39m \u001b[94mcode\u001b[39m E404\n\u001b[1mcorp tool\u001b[22m \u001b[31merror\u001b[39m \u001b[94m404\u001b[39m Not Found - GET https://registry.npmjs.org/<NAME> - Not found\n\u001b[1mcorp tool\u001b[22m \u001b[31merror\u001b[39m \u001b[94m404\u001b[39m\n\u001b[1mcorp tool\u001b[22m \u001b[31merror\u001b[39m \u001b[94m404\u001b[39m  '<NAME>@*' is not in this registry.\n\u001b[1mcorp tool\u001b[22m \u001b[31merror\u001b[39m \u001b[94m404\u001b[39m\n\u001b[1mcorp tool\u001b[22m \u001b[31merror\u001b[39m \u001b[94m404\u001b[39m Note that you can also install from a\n\u001b[1mcorp tool\u001b[22m \u001b[31merror\u001b[39m \u001b[94m404\u001b[39m tarball, folder, http url, or git url.\n\u001b[1mcorp tool\u001b[22m \u001b[31merror\u001b[39m A complete log of this run can be found in: <LOGS>/2027-01-01T00_00_00_000Z-debug-0.log\n" },
  { from: 'recorded', printedBy: "npm 10.5.2, 9.9.4", settings: {}, stderr: "npm ERR! code E404\nnpm ERR! 404 Not Found - GET https://registry.npmjs.org/<NAME> - Not found\nnpm ERR! 404 \nnpm ERR! 404  '<NAME>@*' is not in this registry.\nnpm ERR! 404 \nnpm ERR! 404 Note that you can also install from a\nnpm ERR! 404 tarball, folder, http url, or git url.\n\nnpm ERR! A complete log of this run can be found in: <LOGS>/2027-01-01T00_00_00_000Z-debug-0.log\n" },
  { from: 'recorded', printedBy: "npm 10.5.2, 9.9.4", settings: {color: 'always'}, stderr: "\u001b[37;40mnpm\u001b[0m \u001b[0m\u001b[31;40mERR!\u001b[0m \u001b[0m\u001b[35mcode\u001b[0m E404\n\u001b[0m\u001b[37;40mnpm\u001b[0m \u001b[0m\u001b[31;40mERR!\u001b[0m \u001b[0m\u001b[35m404\u001b[0m Not Found - GET https://registry.npmjs.org/<NAME> - Not found\n\u001b[0m\u001b[37;40mnpm\u001b[0m \u001b[0m\u001b[31;40mERR!\u001b[0m \u001b[0m\u001b[35m404\u001b[0m \n\u001b[0m\u001b[37;40mnpm\u001b[0m \u001b[0m\u001b[31;40mERR!\u001b[0m \u001b[0m\u001b[35m404\u001b[0m  '<NAME>@*' is not in this registry.\n\u001b[0m\u001b[37;40mnpm\u001b[0m \u001b[0m\u001b[31;40mERR!\u001b[0m \u001b[0m\u001b[35m404\u001b[0m \n\u001b[0m\u001b[37;40mnpm\u001b[0m \u001b[0m\u001b[31;40mERR!\u001b[0m \u001b[0m\u001b[35m404\u001b[0m Note that you can also install from a\n\u001b[0m\u001b[37;40mnpm\u001b[0m \u001b[0m\u001b[31;40mERR!\u001b[0m \u001b[0m\u001b[35m404\u001b[0m tarball, folder, http url, or git url.\n\u001b[0m\n\u001b[37;40mnpm\u001b[0m \u001b[0m\u001b[31;40mERR!\u001b[0m\u001b[35m\u001b[0m A complete log of this run can be found in: <LOGS>/2027-01-01T00_00_00_000Z-debug-0.log\n\u001b[0m" },
  { from: 'recorded', printedBy: "npm 10.5.2, 9.9.4", settings: {heading: 'corp tool'}, stderr: "corp tool ERR! code E404\ncorp tool ERR! 404 Not Found - GET https://registry.npmjs.org/<NAME> - Not found\ncorp tool ERR! 404 \ncorp tool ERR! 404  '<NAME>@*' is not in this registry.\ncorp tool ERR! 404 \ncorp tool ERR! 404 Note that you can also install from a\ncorp tool ERR! 404 tarball, folder, http url, or git url.\n\ncorp tool ERR! A complete log of this run can be found in: <LOGS>/2027-01-01T00_00_00_000Z-debug-0.log\n" },
  { from: 'recorded', printedBy: "npm 10.5.2, 9.9.4", settings: {color: 'always', heading: 'corp tool'}, stderr: "\u001b[37;40mcorp tool\u001b[0m \u001b[0m\u001b[31;40mERR!\u001b[0m \u001b[0m\u001b[35mcode\u001b[0m E404\n\u001b[0m\u001b[37;40mcorp tool\u001b[0m \u001b[0m\u001b[31;40mERR!\u001b[0m \u001b[0m\u001b[35m404\u001b[0m Not Found - GET https://registry.npmjs.org/<NAME> - Not found\n\u001b[0m\u001b[37;40mcorp tool\u001b[0m \u001b[0m\u001b[31;40mERR!\u001b[0m \u001b[0m\u001b[35m404\u001b[0m \n\u001b[0m\u001b[37;40mcorp tool\u001b[0m \u001b[0m\u001b[31;40mERR!\u001b[0m \u001b[0m\u001b[35m404\u001b[0m  '<NAME>@*' is not in this registry.\n\u001b[0m\u001b[37;40mcorp tool\u001b[0m \u001b[0m\u001b[31;40mERR!\u001b[0m \u001b[0m\u001b[35m404\u001b[0m \n\u001b[0m\u001b[37;40mcorp tool\u001b[0m \u001b[0m\u001b[31;40mERR!\u001b[0m \u001b[0m\u001b[35m404\u001b[0m Note that you can also install from a\n\u001b[0m\u001b[37;40mcorp tool\u001b[0m \u001b[0m\u001b[31;40mERR!\u001b[0m \u001b[0m\u001b[35m404\u001b[0m tarball, folder, http url, or git url.\n\u001b[0m\n\u001b[37;40mcorp tool\u001b[0m \u001b[0m\u001b[31;40mERR!\u001b[0m\u001b[35m\u001b[0m A complete log of this run can be found in: <LOGS>/2027-01-01T00_00_00_000Z-debug-0.log\n\u001b[0m" },
];

/** Runs real `pack` and keeps what it printed on stderr beside the stand-in. */
const npmPackKept = (realNpm: string) => `#!/bin/sh
${RECORD_CALL}
if [ "$1" = "pack" ]; then
  ${realNpm} "$@" 2> "$(dirname "$0")/pack-stderr.raw"
  status=$?
  cat "$(dirname "$0")/pack-stderr.raw" >&2
  exit $status
fi
exec ${realNpm} "$@"
`;

/** Prints for `pack` what a named npm release printed, put beside the stand-in. */
const npmPackRecorded = (realNpm: string) => `#!/bin/sh
${RECORD_CALL}
if [ "$1" = "pack" ]; then
  cat "$(dirname "$0")/pack-stderr.raw" >&2
  exit 1
fi
exec ${realNpm} "$@"
`;

/** A registry on loopback that answers 404 to every request, as its own process: the runs below block this one. */
const REGISTRY_WITHOUT_PACKAGES = `'use strict';
const http = require('node:http');
const server = http.createServer((req, res) => {
  res.writeHead(404, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ error: 'Not found' }));
});
server.listen(0, '127.0.0.1', () => process.stdout.write(String(server.address().port) + '\\n'));
`;

describe('a package npm answers E404 for is "not found" in every form npm prints its code line in', { timeout: 180_000 }, () => {
  let registry: ChildProcess | undefined;
  let emptyRegistry = '';
  /** What the plain form prints: the form this file's case (c) and the tests of the not-found route use. */
  const plain: Record<string, Run> = {};

  beforeAll(async () => {
    const script = path.join(scratch, 'registry-without-packages.cjs');
    fs.writeFileSync(script, REGISTRY_WITHOUT_PACKAGES);
    registry = spawn(process.execPath, [script], { stdio: ['ignore', 'pipe', 'inherit'] });
    const port = await new Promise<string>((resolve, reject) => {
      let seen = '';
      registry!.stdout!.on('data', (chunk: Buffer) => {
        seen += chunk.toString('utf8');
        if (seen.includes('\n')) resolve(seen.trim());
      });
      registry!.on('error', reject);
      registry!.on('exit', (code) => reject(new Error(`the loopback registry ended with code ${code} before it listened`)));
    });
    emptyRegistry = `http://127.0.0.1:${port}/`;

    const standIn = { tool: 'npm' as const, script: npmPackNotFound(realNpm) };
    [plain.text, plain.revoked, plain.revokedJson] = await Promise.all([
      runAside('forms-plain-text', [NOT_ON_NPM, '--ci'], standIn),
      runAside('forms-plain-revoked', [REVOKED_SCOPED, '--offline', '--ci'], standIn),
      runAside('forms-plain-revoked-json', [REVOKED_SCOPED, '--offline', '--json'], standIn),
    ]);
  });

  afterAll(() => {
    registry?.kill();
  });

  const formRows = CODE_LINE_FORMS.map((form, index) => ({
    index,
    form,
    title: `${form.from}, ${form.printedBy}, ${JSON.stringify(form.settings)} from ${form.settingsIn ?? 'the environment'}`,
  }));

  // The four runs of a row go side by side, and so do the rows: a run of the
  // revoked name stays up for ten seconds after it has printed.
  it.concurrent.each(formRows)('form $index: $title', async ({ index, form }) => {
    const heading = form.settings.heading ?? 'npm';

    const runForm = async (what: string, name: string, args: string[]): Promise<Run> => {
      const label = `forms-${index}-${what}`;
      const bin = path.join(scratch, label, 'bin');
      const home = path.join(scratch, label, 'home');
      for (const d of [bin, home]) fs.mkdirSync(d, { recursive: true });
      if (form.from === 'recorded') {
        fs.writeFileSync(
          path.join(bin, 'pack-stderr.raw'),
          form.stderr!.split('<NAME>').join(name).split('<LOGS>').join(path.join(home, '.npm', '_logs')),
        );
      }
      // The row's settings and no other: a `color` or `heading` of the
      // machine that runs this suite is left out of the child's environment.
      const settings: NodeJS.ProcessEnv = {
        npm_config_color: undefined,
        npm_config_heading: undefined,
        npm_config_loglevel: undefined,
        npm_config_userconfig: path.join(home, '.npmrc'),
        npm_config_registry: emptyRegistry,
      };
      if (form.settingsIn === 'npmrc') {
        fs.writeFileSync(
          path.join(home, '.npmrc'),
          Object.entries(form.settings).map(([key, value]) => `${key}=${value}\n`).join(''),
        );
      } else {
        for (const [key, value] of Object.entries(form.settings)) settings[`npm_config_${key}`] = value;
      }
      const standIn = { tool: 'npm' as const, script: form.from === 'live' ? npmPackKept(realNpm) : npmPackRecorded(realNpm) };
      const r = await runAside(label, [name, ...args], standIn, settings);

      // The stand-in served the download, and npm printed its code line in
      // the form of this row: the heading, the level, `code`, the code, with
      // colour sequences exactly when the row asks for colour.
      expect(r.standInCalls, r.stderr).toContain(`pack ${name}`);
      const printed = fs.readFileSync(path.join(bin, 'pack-stderr.raw'), 'utf8');
      const words = printed.split('\n').map((line) => line.split(ESC).map((part, i) => (i === 0 ? part : part.replace(/^\[[0-9;:]*m/, ''))).join('').trimEnd());
      const codeLines = words.filter((line) => line === `${heading} error code E404` || line === `${heading} ERR! code E404`);
      expect(codeLines, `npm printed its code line in a form this table does not list:\n${JSON.stringify(printed)}`).toHaveLength(1);
      const rawCodeLine = printed.split('\n')[words.indexOf(codeLines[0])];
      expect(rawCodeLine.includes(ESC), JSON.stringify(rawCodeLine)).toBe(form.settings.color === 'always');
      return r;
    };

    const [json, text, revoked, revokedJson] = await Promise.all([
      runForm('json', NOT_ON_NPM, ['--json']),
      runForm('text', NOT_ON_NPM, ['--ci']),
      runForm('revoked', REVOKED_SCOPED, ['--offline', '--ci']),
      runForm('revoked-json', REVOKED_SCOPED, ['--offline', '--json']),
    ]);

    // `--json`: the not-found document, member for member.
    expect(json.status, json.stderr).toBe(EXIT_UNMEASURED);
    const doc = onlyDocument(json);
    expect(Object.keys(doc).sort()).toEqual(['coverage', 'ecosystem', 'error', 'errorHint', 'found', 'hackmyagentVersion', 'name']);
    expect(doc.name).toBe(NOT_ON_NPM);
    expect(doc.found).toBe(false);
    expect(doc.ecosystem).toBe('npm');
    expect(doc.error).toBe(`Package "${NOT_ON_NPM}" not found on npm.`);
    expect(doc.errorHint).toBe(`Verify the URL: https://www.npmjs.com/package/${NOT_ON_NPM}`);
    expect(doc.coverage.measured).toBe(false);
    expect(doc.coverage.examined).toBe(0);
    expect(doc.coverage.reason).toBe('target-not-found');
    expect(doc.coverage.detail).toBe(`${NOT_ON_NPM} was not found on npm, so nothing was scanned.`);

    // Without `--json`: the not-found block, line for line what the plain form prints.
    expect(text.status, text.stderr).toBe(EXIT_UNMEASURED);
    expect(text.stderr).toContain(`Package not found: ${NOT_ON_NPM} (npm)`);
    expect(text.stderr).toContain(`Verify the URL: https://www.npmjs.com/package/${NOT_ON_NPM}`);
    expect(text.stderr).not.toContain('Command failed');
    expect(text.stderr).toBe(plain.text.stderr);
    expect(text.stdout).toBe(plain.text.stdout);

    // The revoked scoped name: CRITICAL and exit 1, in text and in `--json`.
    expect(revoked.status, revoked.stderr).toBe(1);
    expect(revoked.stdout).toContain('CRITICAL RISK');
    expect(revoked.stdout).toContain('Revoked: Skill has been revoked for security reasons');
    expect(revoked.stdout).toBe(plain.revoked.stdout);
    expect(revoked.stderr).toBe(plain.revoked.stderr);

    expect(revokedJson.status, revokedJson.stderr).toBe(plain.revokedJson.status);
    const revokedDoc = onlyDocument(revokedJson);
    expect(revokedDoc.risk).toBe('critical');
    expect(revokedDoc.revocation.revoked).toBe(true);
    expect(revokedDoc.revocation.reason).toBe('Skill has been revoked for security reasons');
    expect(revokedDoc).not.toHaveProperty('found');
  });
});

describe("npm's own code line", () => {
  it('is read on current npm and on older npm', () => {
    expect(npmErrorCode('npm error code E404\nnpm error 404 Not Found - GET https://registry.npmjs.org/x - Not found\n')).toBe('E404');
    expect(npmErrorCode('npm ERR! code E404\nnpm ERR! 404 Not Found - GET https://registry.npmjs.org/x - Not found\n')).toBe('E404');
    expect(npmErrorCode('npm warn something\r\nnpm error code ECONNREFUSED\r\n')).toBe('ECONNREFUSED');
  });

  it('under a heading other than the default, npm is asked for the heading only when a line ends as a code line does', async () => {
    let asked = 0;
    const ask = (heading: string) => async () => {
      asked += 1;
      return heading;
    };
    // The default heading reads: nothing is asked.
    expect(await readNpmFailure('npm error code E404\n', ask('corp tool'))).toEqual({ code: 'E404', heading: 'npm' });
    // No line ends as a code line does: nothing is asked.
    expect(await readNpmFailure('corp tool error 404 Not Found\n', ask('corp tool'))).toEqual({ code: undefined, heading: 'npm' });
    expect(await readNpmFailure(undefined, ask('corp tool'))).toEqual({ code: undefined, heading: 'npm' });
    expect(asked).toBe(0);
    // Another heading: asked once, and read under it.
    expect(await readNpmFailure('corp tool error code E404\n', ask('corp tool'))).toEqual({ code: 'E404', heading: 'corp tool' });
    expect(await readNpmFailure(' error code E404\n', ask(''))).toEqual({ code: 'E404', heading: '' });
    expect(await readNpmFailure('ERR! code E404\n', ask(''))).toEqual({ code: 'E404', heading: '' });
    expect(asked).toBe(3);
    // A line npm quotes is not its code line under the heading npm names either.
    expect(await readNpmFailure('npm error body: npm error code E404\n', ask('npm'))).toEqual({ code: undefined, heading: 'npm' });
    expect(await readNpmFailure('corp tool error body: corp tool error code E404\n', ask('corp tool'))).toEqual({ code: undefined, heading: 'corp tool' });
    // A heading that cannot be learned leaves the code unread.
    expect(await readNpmFailure('corp tool error code E404\n', async () => { throw new Error('npm is gone'); })).toEqual({ code: undefined, heading: 'npm' });
  });

  it('is not read from 404 or Not Found elsewhere in what npm printed', () => {
    expect(npmErrorCode('npm error code ECONNREFUSED\nnpm error FetchError: request to https://registry.npmjs.org/pkg-404 failed\n')).toBe('ECONNREFUSED');
    expect(npmErrorCode('npm error 404 Not Found\n')).toBeUndefined();
    expect(npmErrorCode('npm error body: npm error code E404\n')).toBeUndefined();
    expect(npmErrorCode('Command failed: npm pack code-E404 --pack-destination /tmp/404\n')).toBeUndefined();
    expect(npmErrorCode(undefined)).toBeUndefined();
    expect(npmErrorCode(Buffer.from('npm error code E404\n'))).toBeUndefined();
  });
});

describe('the cause a fetch-failed document names, read from the error object', () => {
  // The very sources the three arms of `check` pass.
  const { npm, github: git, pypi } = FETCH_SOURCES;

  /** An error in the form `execFile` rejects with. */
  function childError(fields: Record<string, unknown>): Error {
    return Object.assign(new Error('Command failed: tool --flag /private/tmp/hma-check-AbCdEf\nraw lines'), fields);
  }

  it('a child the time limit ended is said with the limit', () => {
    expect(fetchFailureCause(childError({ killed: true, signal: 'SIGTERM', code: null }), npm)).toBe('timed out after 60 seconds');
    expect(fetchFailureCause(childError({ killed: true, signal: 'SIGTERM', code: null }), git)).toBe('timed out after 120 seconds');
  });

  it('a child another signal ended is said with the signal', () => {
    expect(fetchFailureCause(childError({ killed: false, signal: 'SIGKILL', code: null }), npm)).toBe('npm pack was stopped by SIGKILL');
  });

  it('a tool that is not installed is said as such', () => {
    expect(fetchFailureCause(childError({ code: 'ENOENT', syscall: 'spawn npm' }), npm)).toBe('npm pack could not be started (ENOENT)');
    expect(fetchFailureCause(childError({ code: 'EACCES', syscall: 'spawn git' }), git)).toBe('git clone could not be started (EACCES)');
  });

  it("npm's own code line decides, on current and on older npm", () => {
    for (const prefix of ['npm error', 'npm ERR!']) {
      const stderr = (code: string) => `${prefix} code ${code}\n${prefix} errno ${code}\n`;
      expect(fetchFailureCause(childError({ code: 1, stderr: stderr('ECONNREFUSED') }), npm)).toBe('the registry could not be reached');
      expect(fetchFailureCause(childError({ code: 1, stderr: stderr('ENOTFOUND') }), npm)).toBe('the registry could not be reached');
      expect(fetchFailureCause(childError({ code: 1, stderr: stderr('EAI_AGAIN') }), npm)).toBe('the registry could not be reached');
      expect(fetchFailureCause(childError({ code: 1, stderr: stderr('ETIMEDOUT') }), npm)).toBe('the request to the registry timed out');
      expect(fetchFailureCause(childError({ code: 1, stderr: stderr('E503') }), npm)).toBe('the registry answered 503');
      expect(fetchFailureCause(childError({ code: 1, stderr: stderr('E403') }), npm)).toBe('the registry answered 403');
      expect(fetchFailureCause(childError({ code: 1, stderr: stderr('EINTEGRITY') }), npm)).toBe('npm reported EINTEGRITY');
    }
  });

  it('a code line inside another line of npm is not npm\'s code line', () => {
    const stderr = 'npm error code EINTEGRITY\nnpm error body: npm error code ECONNREFUSED\n';
    expect(fetchFailureCause(childError({ code: 1, stderr }), npm)).toBe('npm reported EINTEGRITY');
  });

  it("git's `fatal:` line for a connection it could not make decides, and a `remote:` line does not", () => {
    const refused = "Cloning into '/private/tmp/hma-check-gh-AbCdEf/repo'...\nfatal: unable to access 'https://github.com/a/b.git/': Failed to connect to github.com port 443 after 0 ms: Couldn't connect to server\n";
    expect(fetchFailureCause(childError({ code: 128, stderr: refused }), git)).toBe('GitHub could not be reached');
    const noName = "fatal: unable to access 'https://github.com/a/b.git/': Could not resolve host: github.com\n";
    expect(fetchFailureCause(childError({ code: 128, stderr: noName }), git)).toBe('GitHub could not be reached');
    const remote = 'remote: fatal: Could not resolve host: example\nfatal: Authentication failed for \n';
    expect(fetchFailureCause(childError({ code: 128, stderr: remote }), git)).toBe('git clone exited with code 128');
  });

  it('a connection git gave up on is said as such, and the time limit of the child comes first', () => {
    const source = { ...git, connectionTimedOut: true };
    expect(fetchFailureCause(childError({ code: 128 }), source)).toBe('the connection timed out');
    expect(fetchFailureCause(childError({ killed: true, signal: 'SIGTERM', code: null }), source)).toBe('timed out after 120 seconds');
  });

  it('with no code line, the exit code is named', () => {
    expect(fetchFailureCause(childError({ code: 7, stderr: 'something else\n' }), npm)).toBe('npm pack exited with code 7');
    expect(fetchFailureCause(childError({ code: 1, stderr: 'fatal: Authentication failed for \n' }), git)).toBe('git clone exited with code 1');
  });

  it('a status number is said as the answer of the host', () => {
    expect(fetchFailureCause({ status: 503 }, pypi)).toBe('PyPI answered 503');
    expect(fetchFailureCause(Object.assign(new Error('Failed to download x.tar.gz: HTTP 502'), { status: 502 }), pypi)).toBe('PyPI answered 502');
  });

  it('a request that threw is read from the code of its cause', () => {
    const refused = Object.assign(new TypeError('fetch failed'), { cause: Object.assign(new Error('connect ECONNREFUSED 127.0.0.1:443'), { code: 'ECONNREFUSED' }) });
    expect(fetchFailureCause(refused, pypi)).toBe('PyPI could not be reached');
    const slow = Object.assign(new TypeError('fetch failed'), { cause: Object.assign(new Error('Connect Timeout Error'), { code: 'UND_ERR_CONNECT_TIMEOUT' }) });
    expect(fetchFailureCause(slow, pypi)).toBe('the request to PyPI timed out');
  });

  it('an error that says nothing readable gets a plain sentence, never its message', () => {
    for (const err of [new Error('ENOENT: no such file, open /private/tmp/hma-check-AbCdEf/x'), 'a string', undefined, null, 42]) {
      expect(fetchFailureCause(err, pypi)).toBe('the download did not complete');
    }
  });

  it('no cause holds the message of the error, whatever the error', () => {
    const errors = [
      childError({ killed: true, signal: 'SIGTERM' }),
      childError({ code: 'ENOENT', syscall: 'spawn npm' }),
      childError({ code: 1, stderr: 'npm error code ECONNREFUSED\nnpm error A complete log of this run can be found in: /home/u/.npm/_logs/x.log\n' }),
      childError({ code: 128, stderr: "Cloning into '/private/tmp/hma-check-gh-AbCdEf/repo'...\nfatal: unable to access 'https://github.com/a/b.git/': Could not resolve host: github.com\n" }),
      childError({ code: 1 }),
    ];
    for (const err of errors) {
      for (const source of [npm, git, pypi]) {
        const cause = fetchFailureCause(err, source);
        expect(cause).not.toContain('/');
        expect(cause).not.toContain('hma-check');
        expect(cause).not.toContain('Command failed');
      }
    }
  });
});
