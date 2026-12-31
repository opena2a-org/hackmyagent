/**
 * #1003 — `check <GitHub repository>` decides that a clone timed out from
 * what git wrote to stderr, not from the repository's name.
 *
 * Before: the word `timeout` was looked for in the whole error message, which
 * starts with the failed command line and so holds the clone URL and the
 * directory named after the repository. A repository whose owner or name held
 * `timeout` or `Timeout` printed `Error: Cloning "<owner>/<repo>" timed out
 * (120s).` for any clone failure whose message held neither `128` nor
 * `not found`, such as an authentication failure. Now the word is read from
 * the `stderr` field of the clone's error, with the URLs and the quoted paths
 * in git's lines taken out, and only for an error of the clone itself.
 *
 * Hermetic: `git` is a stand-in on PATH that writes git's own lines and exits
 * as git does, the CLI runs with `--offline`, with no proxy variables and with
 * __tests__/helpers/loopback-only.cjs preloaded, so nothing reaches the
 * network.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

// Every case reads a run of the built CLI, so a checkout that has not built
// fails here, naming the command to run, rather than skipping the suite.
beforeAll(assertDistFresh);

const LOOPBACK_ONLY = path.join(__dirname, '..', 'helpers', 'loopback-only.cjs');
const BUILT_SCANNER = path.join(__dirname, '..', '..', 'dist', 'hardening', 'scanner.js');

// Each stand-in leaves a `called` file beside itself, so a case can show that
// the run got as far as the clone.
const RECORD_CALL = `: > "$(dirname "$0")/called"`;

// Stands in for a git whose clone is refused: it writes the `Cloning into`
// line and the authentication failure, quoting the directory and the URL, and
// exits 128 as git does.
const GIT_AUTH_FAILS = `#!/bin/sh
${RECORD_CALL}
for arg in "$@"; do
  case "$arg" in https://*) url="$arg" ;; esac
  dest="$arg"
done
printf "Cloning into '%s'...\\n" "$dest" >&2
printf "fatal: Authentication failed for '%s/'\\n" "$url" >&2
exit 128
`;

// Stands in for a git that gives up on the connection itself, quoting the
// URL.
const GIT_SAYS_TIMEOUT = `#!/bin/sh
${RECORD_CALL}
for arg in "$@"; do
  case "$arg" in https://*) url="$arg" ;; esac
done
printf "fatal: unable to access '%s/': Failed to connect to github.com port 443 after 75002 ms: Timeout was reached\\n" "$url" >&2
exit 128
`;

// Stands in for a git that follows a redirect before the clone is refused: the
// `redirecting to` line names the URL unquoted, as git prints it.
const GIT_REDIRECT_THEN_AUTH_FAILS = `#!/bin/sh
${RECORD_CALL}
for arg in "$@"; do
  case "$arg" in https://*) url="$arg" ;; esac
done
printf "warning: redirecting to %s/\\n" "$url" >&2
printf "fatal: Authentication failed for '%s/'\\n" "$url" >&2
exit 128
`;

// Stands in for a git whose clone succeeds: the last argument is where the
// clone goes, and it gets one file there.
const GIT_CLONES = `#!/bin/sh
${RECORD_CALL}
for dest; do :; done
mkdir -p "$dest" && printf '# Example repository\\n' > "$dest/README.md"
`;

// Makes every scan reject with an error whose message is $HMA_TEST_SCAN_ERROR.
const SCAN_REJECTS = `'use strict';
const { HardeningScanner } = require(${JSON.stringify(BUILT_SCANNER)});
HardeningScanner.prototype.scan = async function scan() {
  throw new Error(process.env.HMA_TEST_SCAN_ERROR);
};
`;

// A scan error after a clone that finished. It holds the word, and neither
// `128` nor `not found`, which choose other lines.
const SCAN_ERROR = 'injected scan step: socket timeout';

/** Targets whose owner or name holds the word, as typed and as shown. */
const TARGETS = [
  { kind: '`<owner>/<repo>` whose name holds `Timeout`', typed: 'example-org/Timeout-repo', shown: 'example-org/Timeout-repo' },
  { kind: '`<owner>/<repo>` whose name holds `timeout`', typed: 'example-org/timeout-repo', shown: 'example-org/timeout-repo' },
  { kind: '`<owner>/<repo>` whose owner holds `Timeout`', typed: 'Timeout-org/example-repo', shown: 'Timeout-org/example-repo' },
  { kind: 'a github.com URL whose path holds `Timeout`', typed: 'https://github.com/example-org/Timeout-repo', shown: 'example-org/Timeout-repo' },
  { kind: 'a github.com `.git` URL whose path holds `timeout`', typed: 'https://github.com/example-org/timeout-repo.git', shown: 'example-org/timeout-repo' },
] as const;

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
  gitCalled: boolean;
}

let scratch = '';

function run(label: string, gitScript: string, target: string, extraEnv: NodeJS.ProcessEnv = {}, preloads: string[] = []): Run {
  const dir = path.join(scratch, label);
  const bin = path.join(dir, 'bin');
  const home = path.join(dir, 'home');
  const opena2aHome = path.join(dir, 'opena2a');
  for (const d of [bin, home, opena2aHome]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(bin, 'git'), gitScript, { mode: 0o755 });

  const env: NodeJS.ProcessEnv = { ...process.env };
  delete env.ANTHROPIC_API_KEY; // no hosted analysis: the run stays local
  // A proxy on loopback would carry a request on to the network.
  for (const name of ['HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'all_proxy', 'NODE_USE_ENV_PROXY']) {
    delete env[name];
  }
  const r = spawnSync(process.execPath, [CLI, 'check', target, '--offline'], {
    encoding: 'utf8',
    timeout: 120_000,
    maxBuffer: 64 * 1024 * 1024,
    env: {
      ...env,
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      HOME: home,
      OPENA2A_HOME: opena2aHome,
      PATH: `${bin}${path.delimiter}${process.env.PATH ?? ''}`,
      NODE_OPTIONS: [env.NODE_OPTIONS, ...[LOOPBACK_ONLY, ...preloads].map((file) => `--require "${file}"`)].filter(Boolean).join(' '),
      ...extraEnv,
      OPENA2A_TELEMETRY: extraEnv.OPENA2A_TELEMETRY ?? 'off',
    },
  });
  return {
    status: r.status,
    stdout: r.stdout ?? '',
    stderr: r.stderr ?? '',
    gitCalled: fs.existsSync(path.join(bin, 'called')),
  };
}

const authRuns: Run[] = [];
const timeoutRuns: Run[] = [];
const redirectRuns: Run[] = [];
const scanFailedRuns: Run[] = [];

beforeAll(() => {
  // Removed when this file finishes.
  scratch = tempDir('hma-1003-gh-clone-');
  const scanRejects = path.join(scratch, 'scan-rejects.cjs');
  fs.writeFileSync(scanRejects, SCAN_REJECTS);
  TARGETS.forEach(({ typed }, i) => {
    authRuns.push(run(`auth-${i}`, GIT_AUTH_FAILS, typed));
    timeoutRuns.push(run(`timeout-${i}`, GIT_SAYS_TIMEOUT, typed));
    redirectRuns.push(run(`redirect-${i}`, GIT_REDIRECT_THEN_AUTH_FAILS, typed));
    scanFailedRuns.push(run(`scan-failed-${i}`, GIT_CLONES, typed, { HMA_TEST_SCAN_ERROR: SCAN_ERROR }, [scanRejects]));
  });
}, 600_000);

const CASES = TARGETS.map((t, i) => ({ ...t, i }));

describe('#1003 check <GitHub repository> whose clone git refused does not say that it timed out', () => {
  it.each(CASES)('for $kind', ({ i }) => {
    const r = authRuns[i];
    expect(r.gitCalled, r.stderr).toBe(true);
    expect(r.status, r.stderr).toBe(2);
    expect(r.stderr).not.toContain('timed out');
    expect(r.stderr).not.toContain('Try cloning manually');
    expect(r.stderr).toContain('Authentication failed');
  });
});

describe('#1003 check <GitHub repository> whose git error says `Timeout was reached` still says that it timed out', () => {
  it.each(CASES)('for $kind', ({ shown, i }) => {
    const r = timeoutRuns[i];
    expect(r.gitCalled, r.stderr).toBe(true);
    expect(r.status, r.stderr).toBe(2);
    expect(r.stderr).toContain(`Error: Cloning "${shown}" timed out (120s). The repo may be too large.`);
    expect(r.stderr).toContain('Try cloning manually and scanning the local path:');
    expect(r.stderr).not.toContain('fatal:');
  });
});

describe('#1003 check <GitHub repository> takes the URLs out of git stderr before it looks for `timeout`', () => {
  it.each(CASES)('an unquoted URL in a `redirecting to` line does not read as a timeout, for $kind', ({ i }) => {
    const r = redirectRuns[i];
    expect(r.gitCalled, r.stderr).toBe(true);
    expect(r.status, r.stderr).toBe(2);
    expect(r.stderr).not.toContain('timed out');
    expect(r.stderr).not.toContain('Try cloning manually');
    expect(r.stderr).toContain('Authentication failed');
  });
});

describe('#1003 check <GitHub repository> does not say the clone timed out for an error after the clone finished', () => {
  it.each(CASES)('a scan error whose message holds `timeout`, for $kind', ({ i }) => {
    const r = scanFailedRuns[i];
    expect(r.gitCalled, r.stderr).toBe(true);
    expect(r.status, r.stderr).toBe(2);
    expect(r.stderr).not.toContain('timed out');
    expect(r.stderr).not.toContain('Try cloning manually');
    expect(r.stderr).toContain(`Error: ${SCAN_ERROR}`);
  });
});
