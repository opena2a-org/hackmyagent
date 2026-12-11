/**
 * #1003 — `check <GitHub repo>` decides that a clone timed out from what git
 * wrote to stderr, not from the URL.
 *
 * Before: the word `timeout` was looked for in the whole error message, which
 * starts with the failed command line and so holds the clone URL and the
 * directory named after the repo. A repo whose name held `Timeout` or
 * `timeout` printed `Error: Cloning "<org>/<repo>" timed out (120s).` for any
 * clone failure whose message held neither `128` nor `not found`, such as an
 * authentication failure. Now the word is read from git's stderr, with the
 * URLs and the quoted paths in git's lines taken out.
 *
 * Hermetic: `git` is a stand-in on PATH that writes git's own lines and exits
 * 128, the CLI runs with `--offline`, with no proxy variables and with
 * __tests__/helpers/loopback-only.cjs preloaded, so nothing reaches the
 * network.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFresh);

const LOOPBACK_ONLY = path.join(__dirname, '..', 'helpers', 'loopback-only.cjs');

// Stands in for a git whose clone is refused: it writes the `Cloning into`
// line and the authentication failure, quoting the URL, and exits 128 as git
// does.
const GIT_AUTH_FAILS = `#!/bin/sh
for arg in "$@"; do
  case "$arg" in https://*) url="$arg" ;; esac
  dest="$arg"
done
printf "Cloning into '%s'...\\n" "$dest" >&2
printf "fatal: Authentication failed for '%s/'\\n" "$url" >&2
exit 128
`;

// Stands in for a git that gives up on the connection itself.
const GIT_SAYS_TIMEOUT = `#!/bin/sh
for arg in "$@"; do
  case "$arg" in https://*) url="$arg" ;; esac
  dest="$arg"
done
printf "Cloning into '%s'...\\n" "$dest" >&2
printf "fatal: unable to access '%s/': Failed to connect to github.com port 443 after 75002 ms: Timeout was reached\\n" "$url" >&2
exit 128
`;

// Stands in for a git that follows a redirect before the clone is refused: the
// `redirecting to` line names a URL that holds `timeout`, unquoted, as git
// prints it.
const GIT_REDIRECT_THEN_AUTH_FAILS = `#!/bin/sh
for arg in "$@"; do
  case "$arg" in https://*) url="$arg" ;; esac
done
printf "warning: redirecting to https://github.com/example-org/timeout-repo.git/\\n" >&2
printf "fatal: Authentication failed for '%s/'\\n" "$url" >&2
exit 128
`;

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
}

let scratch = '';

function run(label: string, gitScript: string, target: string): Run {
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
    killSignal: 'SIGKILL',
    env: {
      ...env,
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      HOME: home,
      OPENA2A_HOME: opena2aHome,
      PATH: `${bin}${path.delimiter}${process.env.PATH ?? ''}`,
      NODE_OPTIONS: [env.NODE_OPTIONS, `--require "${LOOPBACK_ONLY}"`].filter(Boolean).join(' '),
    },
  });
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

/** GitHub targets whose repo name holds the word, and the name shown. */
const TARGETS = [
  { kind: 'a GitHub URL whose repo name holds `Timeout`', target: 'https://github.com/example-org/Timeout-repo', shown: 'example-org/Timeout-repo' },
  { kind: 'a GitHub URL with `.git` whose repo name holds `timeout`', target: 'https://github.com/example-org/timeout-repo.git', shown: 'example-org/timeout-repo' },
  { kind: 'an org/repo shorthand whose repo name holds `Timeout`', target: 'example-org/Timeout-repo', shown: 'example-org/Timeout-repo' },
] as const;

const authRuns: Run[] = [];
const timeoutRuns: Run[] = [];
let redirectRun: Run;

beforeAll(() => {
  // Removed when this file finishes.
  scratch = tempDir('hma-1003-gh-clone-');
  TARGETS.forEach(({ target }, i) => {
    authRuns.push(run(`auth-${i}`, GIT_AUTH_FAILS, target));
    timeoutRuns.push(run(`timeout-${i}`, GIT_SAYS_TIMEOUT, target));
  });
  redirectRun = run('redirect', GIT_REDIRECT_THEN_AUTH_FAILS, 'example-org/example-repo');
}, 600_000);

describe('#1003 check <GitHub repo> whose clone git refused does not say that it timed out', () => {
  it.each(TARGETS.map((t, i) => ({ ...t, i })))('for $kind', ({ i }) => {
    const r = authRuns[i];
    expect(r.status, r.stderr).toBe(2);
    expect(r.stderr).not.toContain('timed out');
    expect(r.stderr).not.toContain('Try cloning manually');
  });
});

describe('#1003 check <GitHub repo> whose git error says `Timeout was reached` still says that it timed out', () => {
  it.each(TARGETS.map((t, i) => ({ ...t, i })))('for $kind', ({ shown, i }) => {
    const r = timeoutRuns[i];
    expect(r.status, r.stderr).toBe(2);
    expect(r.stderr).toContain(`Error: Cloning "${shown}" timed out (120s). The repo may be too large.`);
  });
});

describe('#1003 check <GitHub repo> takes the URLs out of git stderr before it looks for `timeout`', () => {
  it('an unquoted URL that holds `timeout` in a `redirecting to` line does not read as a timeout', () => {
    const r = redirectRun;
    expect(r.status, r.stderr).toBe(2);
    expect(r.stderr).not.toContain('timed out');
  });
});
