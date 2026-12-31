/**
 * `check <git URL>` with a user name and password (or token) in the URL hands
 * them to `git clone` and to nothing else.
 *
 * Before this, the name of the scan `check` shares with the registry (with
 * contribution on and a terminal on standard input) was the URL without its
 * scheme, userinfo included, and a share that failed queued the same name in
 * `$OPENA2A_HOME/hma-pending-scans.json`, which the next share sends. The run
 * printed it in its `Cloning ...` line, its header and its Next Steps, and
 * `--json` carried it in `name` and `url`. A clone that failed quoted it in
 * the error line and in the `--json` `target`.
 *
 * When the clone of a URL with an `@` before its host fails, with or without
 * `.git`, git's own error lines are not printed. git can quote the user name
 * or the password there in a form that is not the URL as typed: the URL from
 * its first `@` on when two come before the host, or `<scheme>://<user>@<host>`
 * when it cannot ask for a password.
 *
 * The userinfo ends where the program that reads the URL, git or `fetch`,
 * ends the authority. So a URL with none is reported as typed, also when its
 * query or a `\` puts an `@` after the host. A password that holds a raw `?`,
 * which ends the authority inside the userinfo, is masked instead.
 *
 * A forge URL with no `.git` is cloned when it has at most one `@` before its
 * host. git ends the user name at the first `@`, so one with two goes to
 * `fetch`.
 *
 * Hermetic: `git` is a shim on PATH that records its arguments and copies a
 * local fixture tree; the registry is a capture server on localhost that
 * records every request and answers 503, so the scan is also queued; and
 * contribution is switched on in a scratch OPENA2A_HOME. The server runs in a
 * child process because `spawnSync` blocks this worker's event loop. The CLI
 * runs with no proxy variables and with __tests__/helpers/loopback-only.cjs
 * preloaded through NODE_OPTIONS, so a Node process it starts has it too: a
 * connection to any host but loopback is refused before it is made. That
 * includes what a scan with contribution on sends beyond the registry it is
 * given, the classification telemetry and, under a fresh HOME, the classifier
 * download. Nothing reaches the network. Every credential-bearing URL is
 * assembled at runtime.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

// Every case reads a run of the built CLI, so a checkout that has not built
// fails here, naming the command to run, rather than skipping the suite.
beforeAll(assertDistFresh);

const TTY_PRELOAD = path.join(__dirname, '..', 'fixtures', 'stdin-tty-preload.cjs');
const LOOPBACK_ONLY = path.join(__dirname, '..', 'helpers', 'loopback-only.cjs');

const USER = 'fakeuser';
const SECRET = ['FAKE', 'secret', '123'].join('');
const REPO = 'gitlab.com/example-org/example-repo';
const LEGACY_REPO = 'gitlab.com/example-org/legacy-repo';
const EMPTY_USERINFO_REPO = 'gitlab.com/example-org/empty-userinfo-repo';
const EARLIER_FORM_REPO = 'gitlab.com/example-org/earlier-form-repo';
const TYPED_URL = `https://${USER}:${SECRET}@${REPO}.git`;
const SHOWN_URL = `https://${REPO}.git`;

const GIT_SHIM = `#!/bin/sh
# Stands in for git: \`git clone ... <url> <dest>\` records its arguments and
# copies the fixture tree to <dest>, or fails when HMA_TEST_GIT_FAIL is set,
# or answers as a missing repository, quoting <url>, when
# HMA_TEST_GIT_NOT_FOUND is set. When HMA_TEST_GIT_QUOTES is set it fails with
# an error line that quotes <url> in a form git prints that is not <url> as
# typed: "after-first-at" quotes it from its first @ on, as git quotes a URL
# it cannot access, and "user-name" quotes <scheme>://<user>@<host>, as git
# does when it cannot ask for a password. Any other git command fails.
if [ "$1" = "clone" ]; then
  printf '%s\\n' "$@" > "$HMA_TEST_GIT_ARGS"
  for dest in "$@"; do url="$last"; last="$dest"; done
  if [ -n "$HMA_TEST_GIT_FAIL" ]; then
    echo "fatal: unable to access the repository" >&2
    exit 1
  fi
  if [ -n "$HMA_TEST_GIT_NOT_FOUND" ]; then
    echo "remote: Repository not found." >&2
    echo "fatal: repository '$url' not found" >&2
    exit 128
  fi
  if [ -n "$HMA_TEST_GIT_QUOTES" ]; then
    scheme="\${url%%://*}"
    rest="\${url#*://}"
    if [ "$HMA_TEST_GIT_QUOTES" = "user-name" ]; then
      authority="\${rest%%/*}"
      user="\${authority%%@*}"
      printf '%s\\n' "fatal: could not read Password for '$scheme://\${user%%:*}@\${authority##*@}': terminal prompts disabled" >&2
    else
      printf '%s\\n' "fatal: unable to access '$scheme://\${rest#*@}/': The requested URL returned error: 403" >&2
    fi
    exit 128
  fi
  mkdir -p "$dest" && cp -R "$HMA_TEST_CLONE_SOURCE/." "$dest/"
  exit $?
fi
exit 1
`;

const SERVER_SRC = `
const http = require('node:http');
const fs = require('node:fs');
const capture = process.argv[2];
const server = http.createServer((req, res) => {
  let body = '';
  req.setEncoding('utf8');
  req.on('data', (chunk) => { body += chunk; });
  req.on('end', () => {
    fs.appendFileSync(capture, JSON.stringify({ method: req.method, url: req.url, headers: req.headers, body }) + '\\n');
    res.statusCode = 503;
    res.setHeader('content-type', 'application/json');
    res.end('{"error":"unavailable"}');
  });
});
server.listen(0, 'localhost', () => {
  process.stdout.write(String(server.address().port) + '\\n');
});
`;

interface CapturedRequest { method: string; url: string; body: string }

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
  gitArgs: string[];
  pendingText: string | null;
  /** The requests the registry received during this run, in order. */
  requests: CapturedRequest[];
  /** The connections the CLI opened, `allowed <host>:<port>` or `refused <host>:<port>`. */
  connections: string[];
}

let scratch = '';
let source = '';
let binDir = '';
let capturePath = '';
let base = '';
let serverProc: ChildProcess | undefined;
let textRun: Run;
let jsonRun: Run;
let failedCloneRun: Run;
let legacyQueueRun: Run;
const fetchPathRuns: Array<{ typed: string; requestPath: string; run: Run }> = [];
let backslashPasswordRun: Run;
let notFoundRun: Run;
let fetchUserinfoRun: Run;
let forgeUserinfoRun: Run;
let forgePasswordOnlyRun: Run;
let forgeEmptyUserinfoRun: Run;
let questionPasswordRun: Run;
let forgeNoUserinfoFailedRun: Run;
let forgeEmailUserRun: Run;
let forgeAtPasswordRun: Run;
let forgeUserNameQuotedRun: Run;
let gitSuffixNoUserinfoFailedRun: Run;
let gitSuffixEmailUserRun: Run;
let gitSuffixUserNameQuotedRun: Run;

function captured(): { raw: string; requests: CapturedRequest[] } {
  const raw = fs.existsSync(capturePath) ? fs.readFileSync(capturePath, 'utf8') : '';
  return { raw, requests: raw.split('\n').filter(Boolean).map((line) => JSON.parse(line) as CapturedRequest) };
}

function publishPosts(r: Run): CapturedRequest[] {
  return r.requests.filter((q) => q.method === 'POST' && q.url === '/api/v1/trust/publish');
}

function run(
  label: string,
  extraArgs: string[],
  extraEnv: NodeJS.ProcessEnv = {},
  pendingSeed?: unknown[],
  typedUrl: string = TYPED_URL,
): Run {
  const dir = path.join(scratch, label);
  const home = path.join(dir, 'home');
  const opena2aHome = path.join(dir, 'opena2a');
  const gitArgsPath = path.join(dir, 'git-args.txt');
  const connectLogPath = path.join(dir, 'connections.txt');
  const pendingPath = path.join(opena2aHome, 'hma-pending-scans.json');
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(opena2aHome, { recursive: true });
  fs.writeFileSync(path.join(opena2aHome, 'config.json'), JSON.stringify({ contribute: { enabled: true } }) + '\n');
  if (pendingSeed) fs.writeFileSync(pendingPath, JSON.stringify(pendingSeed, null, 2));

  // Runs are sequential and the CLI has exited, its requests answered, by the
  // time spawnSync returns, so the requests after `before` are this run's.
  const before = captured().requests.length;
  const env: NodeJS.ProcessEnv = { ...process.env };
  delete env.ANTHROPIC_API_KEY; // no hosted analysis: the run stays local
  // A proxy on loopback would carry a request on to the network.
  for (const name of ['HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'all_proxy', 'NODE_USE_ENV_PROXY']) {
    delete env[name];
  }
  const r = spawnSync(process.execPath, ['--require', TTY_PRELOAD, CLI, 'check', typedUrl, ...extraArgs], {
    encoding: 'utf8',
    timeout: 120_000,
    maxBuffer: 64 * 1024 * 1024,
    env: {
      ...env,
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      HOME: home,
      OPENA2A_HOME: opena2aHome,
      REGISTRY_URL: base,
      PATH: `${binDir}${path.delimiter}${process.env.PATH ?? ''}`,
      HMA_TEST_CLONE_SOURCE: source,
      HMA_TEST_GIT_ARGS: gitArgsPath,
      NODE_OPTIONS: [env.NODE_OPTIONS, `--require "${LOOPBACK_ONLY}"`].filter(Boolean).join(' '),
      HMA_TEST_CONNECT_LOG: connectLogPath,
      ...extraEnv,
      OPENA2A_TELEMETRY: extraEnv.OPENA2A_TELEMETRY ?? 'off',
    },
  });
  return {
    status: r.status,
    stdout: r.stdout ?? '',
    stderr: r.stderr ?? '',
    gitArgs: fs.existsSync(gitArgsPath) ? fs.readFileSync(gitArgsPath, 'utf8').split('\n').filter(Boolean) : [],
    pendingText: fs.existsSync(pendingPath) ? fs.readFileSync(pendingPath, 'utf8') : null,
    requests: captured().requests.slice(before),
    connections: fs.existsSync(connectLogPath) ? fs.readFileSync(connectLogPath, 'utf8').split('\n').filter(Boolean) : [],
  };
}

function jsonDocument(stdout: string): Record<string, unknown> {
  return JSON.parse(stdout.slice(stdout.indexOf('{'), stdout.lastIndexOf('}') + 1));
}

beforeAll(async () => {
  // Removed when this file finishes, after the afterAll below stops the server.
  scratch = tempDir('hma-url-userinfo-');
  source = path.join(scratch, 'source');
  binDir = path.join(scratch, 'bin');
  capturePath = path.join(scratch, 'capture.jsonl');
  fs.mkdirSync(source, { recursive: true });
  fs.mkdirSync(binDir, { recursive: true });
  fs.writeFileSync(path.join(source, 'package.json'), JSON.stringify({ name: 'example-repo', version: '1.0.0' }, null, 2) + '\n');
  fs.writeFileSync(path.join(source, 'index.js'), "module.exports = function greet(name) { return 'hello ' + name; };\n");
  fs.writeFileSync(path.join(source, 'README.md'), '# example-repo\n\nA small library.\n');
  fs.writeFileSync(path.join(binDir, 'git'), GIT_SHIM, { mode: 0o755 });

  const serverFile = path.join(scratch, 'server.js');
  fs.writeFileSync(serverFile, SERVER_SRC);
  serverProc = spawn(process.execPath, [serverFile, capturePath], { stdio: ['ignore', 'pipe', 'ignore'] });
  const port = await new Promise<string>((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('capture server did not start')), 10_000);
    serverProc!.stdout!.once('data', (d) => { clearTimeout(t); resolve(String(d).trim()); });
    serverProc!.once('exit', () => { clearTimeout(t); reject(new Error('capture server exited')); });
  });
  // `check` accepts a plain-http registry only on localhost.
  base = `http://localhost:${port}`;

  textRun = run('text', []);
  jsonRun = run('json', ['--json']);
  failedCloneRun = run('failed-clone', ['--json'], { HMA_TEST_GIT_FAIL: '1' });
  // A queue holding scans under the names an earlier version gave them, one
  // of a URL with userinfo and one of a URL with an empty userinfo, each in
  // the form a share is queued in now (the submission that failed), and one
  // of a URL with userinfo in the form an earlier version queued it, with a
  // finding count and no findings.
  legacyQueueRun = run('legacy-queue', [], {}, [
    ...[`${USER}:${SECRET}@${LEGACY_REPO}`, `@${EMPTY_USERINFO_REPO}`].map((name) => ({
      name,
      score: 90,
      maxScore: 100,
      projectType: 'library',
      toolVersion: '0.0.1-queued',
      scanTimestamp: '2026-10-01T00:00:00.000Z',
      findings: [{ checkId: 'TEST-QUEUED-001', name: 'queued check', severity: 'low', passed: false, message: 'queued message', category: 'injection' }],
    })),
    {
      name: `${USER}:${SECRET}@${EARLIER_FORM_REPO}`,
      score: 90,
      maxScore: 100,
      projectType: 'library',
      findingCount: 1,
      timestamp: '2026-10-01T00:00:00.000Z',
    },
  ]);
  // URLs with no userinfo, where a query or a `\` puts an `@` after the host.
  // With no `.git`, `check` fetches them: its HEAD goes to the capture server,
  // which answers 503, and the run ends unmeasured.
  for (const [label, suffix, requestPath] of [
    ['query-at', '?ref=@evil.example/pkg.tgz', '/?ref=@evil.example/pkg.tgz'],
    ['query-version', '?file=pkg@1.0.0', '/?file=pkg@1.0.0'],
    ['backslash-at', '\\@evil.example/pkg.tgz', '/@evil.example/pkg.tgz'],
  ] as const) {
    const typed = `${base}${suffix}`;
    fetchPathRuns.push({ typed, requestPath, run: run(label, ['--json'], {}, undefined, typed) });
  }
  // A password that holds a `\`, which git, unlike `fetch`, reads as part of
  // the userinfo.
  backslashPasswordRun = run('backslash-password', ['--json'], {}, undefined, `https://${USER}:${SECRET}\\x@${REPO}.git`);
  // git answers that the repository does not exist.
  notFoundRun = run('not-found', [], { HMA_TEST_GIT_NOT_FOUND: '1' });
  // Userinfo and no `.git` on a host that is not a forge: `check` fetches it.
  fetchUserinfoRun = run('fetch-userinfo', [], {}, undefined, `http://${USER}:${SECRET}@${new URL(base).host}/pkg.tgz`);
  // Userinfo and no `.git` on a forge: `check` clones it.
  forgeUserinfoRun = run('forge-userinfo', ['--json'], {}, undefined, `https://${USER}:${SECRET}@${REPO}`);
  // The same with a password and no user name, which `fetch` refuses too, and
  // with an `@` and neither, which `fetch` accepts: `check` clones both, and
  // does not fetch the forge's web page.
  forgePasswordOnlyRun = run('forge-password-only', ['--json'], {}, undefined, `https://:${SECRET}@${REPO}`);
  forgeEmptyUserinfoRun = run('forge-empty-userinfo', ['--json'], {}, undefined, `https://@${REPO}`);
  // A password that holds a raw `?`, where git ends the authority, so git
  // reads the user name and the start of the password as a host and port.
  questionPasswordRun = run('question-password', ['--json'], { HMA_TEST_GIT_FAIL: '1' }, undefined, `https://${USER}:pa?${SECRET}@${REPO}.git`);
  // Forge URLs with no `.git`, and a git that fails quoting the URL in a form
  // that is not the URL as typed. First one with no user name or password,
  // which earlier versions cloned too.
  forgeNoUserinfoFailedRun = run('forge-no-userinfo-failed', [], { HMA_TEST_GIT_QUOTES: 'after-first-at' }, undefined, `https://${REPO}`);
  // Two `@` before the host: an email address as the user name, and a raw `@`
  // in the password. git ends the user name at the first `@`, so it would
  // quote the rest, password included.
  forgeEmailUserRun = run('forge-email-user', [], { HMA_TEST_GIT_QUOTES: 'after-first-at' }, undefined, `https://${USER}@example.com:${SECRET}@${REPO}`);
  forgeAtPasswordRun = run('forge-at-password', ['--json'], { HMA_TEST_GIT_QUOTES: 'after-first-at' }, undefined, `https://${USER}:pa@${SECRET}@${REPO}`);
  // One `@`, a user name and no password, and a git that cannot ask for one.
  forgeUserNameQuotedRun = run('forge-user-name-quoted', ['--json'], { HMA_TEST_GIT_QUOTES: 'user-name' }, undefined, `https://${USER}@${REPO}`);
  // The same three failures for URLs that end in `.git`, which `check` hands
  // to git with any number of `@` before the host.
  gitSuffixNoUserinfoFailedRun = run('git-suffix-no-userinfo-failed', [], { HMA_TEST_GIT_QUOTES: 'after-first-at' }, undefined, SHOWN_URL);
  gitSuffixEmailUserRun = run('git-suffix-email-user', ['--json'], { HMA_TEST_GIT_QUOTES: 'after-first-at' }, undefined, `https://${USER}@example.com:${SECRET}@${REPO}.git`);
  gitSuffixUserNameQuotedRun = run('git-suffix-user-name-quoted', [], { HMA_TEST_GIT_QUOTES: 'user-name' }, undefined, `https://${USER}@${REPO}.git`);
}, 400_000);

/** Every run in this file. */
function allRuns(): Run[] {
  return [
    textRun, jsonRun, failedCloneRun, legacyQueueRun,
    ...fetchPathRuns.map((f) => f.run),
    backslashPasswordRun, notFoundRun, fetchUserinfoRun, forgeUserinfoRun,
    forgePasswordOnlyRun, forgeEmptyUserinfoRun, questionPasswordRun,
    forgeNoUserinfoFailedRun, forgeEmailUserRun, forgeAtPasswordRun, forgeUserNameQuotedRun,
    gitSuffixNoUserinfoFailedRun, gitSuffixEmailUserRun, gitSuffixUserNameQuotedRun,
  ];
}

afterAll(() => {
  serverProc?.kill();
});

describe('check <git URL> keeps the URL\'s userinfo out of what it prints and publishes', () => {
  it('harness: the run clones through the shim with the URL as typed, and shares one scan', () => {
    expect(textRun.status, textRun.stderr).toBe(0);
    expect(textRun.gitArgs[0]).toBe('clone');
    expect(textRun.gitArgs).toContain(TYPED_URL);
    expect(publishPosts(textRun)).toHaveLength(1);
  });

  it('harness: the CLI\'s connections pass through the loopback-only preload, which let none leave loopback', () => {
    // The share reached the capture server through the preload, so the
    // preload is loaded and on the path the CLI's requests take.
    expect(textRun.connections).toContain(`allowed ${new URL(base).host}`);
    expect(allRuns()).toHaveLength(21);
    const allowed = allRuns()
      .flatMap((r) => r.connections)
      .filter((c) => c.startsWith('allowed '));
    for (const c of allowed) expect(c).toMatch(/^allowed (localhost|127(\.\d{1,3}){3}|::1|\[::1\]):\d+$/);
  });

  it('the scan it publishes is named by host and path, without the userinfo', () => {
    const [post] = publishPosts(textRun);
    expect(JSON.parse(post.body).name).toBe(REPO);
    expect(post.body).not.toContain(SECRET);
    expect(post.body).not.toContain(USER);
  });

  it('no request the registry received, in any run here, carries any part of the userinfo', () => {
    const { raw, requests } = captured();
    expect(requests.length).toBeGreaterThan(0);
    expect(raw).not.toContain(SECRET);
    expect(raw).not.toContain(USER);
  });

  it('the scan queued after the failed share has the same name', () => {
    expect(textRun.pendingText, 'the 503 should leave the scan queued').not.toBeNull();
    const queued = JSON.parse(textRun.pendingText!) as Array<{ name: string }>;
    expect(queued.map((q) => q.name)).toEqual([REPO]);
    expect(textRun.pendingText).not.toContain(SECRET);
    expect(textRun.pendingText).not.toContain(USER);
  });

  it('the terminal output names the repository without the userinfo', () => {
    expect(textRun.stderr).toContain(`Cloning ${REPO}...`);
    const output = textRun.stdout + textRun.stderr;
    expect(output).toContain(REPO);
    expect(output).not.toContain(SECRET);
    expect(output).not.toContain(USER);
  });

  it('--json reports the URL and the name without the userinfo, and shares nothing', () => {
    expect(jsonRun.gitArgs).toContain(TYPED_URL);
    const doc = jsonDocument(jsonRun.stdout);
    expect(doc.url).toBe(SHOWN_URL);
    expect(doc.name).toBe(REPO);
    expect(jsonRun.stdout + jsonRun.stderr).not.toContain(SECRET);
    expect(jsonRun.stdout + jsonRun.stderr).not.toContain(USER);
    expect(jsonRun.pendingText).toBeNull();
    expect(publishPosts(jsonRun)).toHaveLength(0);
  });

  it('a clone that fails is reported without the userinfo, in its error line and its --json target', () => {
    expect(failedCloneRun.status, failedCloneRun.stderr).toBe(2);
    expect(failedCloneRun.gitArgs).toContain(TYPED_URL);
    // The error names the URL as it is shown, and quotes neither the failed
    // command line nor the error line of the git stand-in.
    expect(failedCloneRun.stderr).toContain(`Could not clone repository from "${SHOWN_URL}".`);
    expect(failedCloneRun.stderr).not.toContain('--single-branch');
    expect(failedCloneRun.stderr).not.toContain('fatal:');
    expect(jsonDocument(failedCloneRun.stdout).target).toBe(SHOWN_URL);
    expect(failedCloneRun.stdout + failedCloneRun.stderr).not.toContain(SECRET);
    expect(failedCloneRun.stdout + failedCloneRun.stderr).not.toContain(USER);
    expect(failedCloneRun.pendingText).toBeNull();
    expect(publishPosts(failedCloneRun)).toHaveLength(0);
  });

  it('a scan queued under the userinfo name is sent and kept under the name without it', () => {
    const names = publishPosts(legacyQueueRun).map((p) => JSON.parse(p.body).name as string);
    // The scan queued for `https://@<repo>.git` under `@<repo>` is sent under
    // the name a new scan of that URL gets. The one queued in an earlier
    // version's form, with no findings, is not sent under either name.
    expect(names.sort()).toEqual([REPO, LEGACY_REPO, EMPTY_USERINFO_REPO].sort());
    for (const post of publishPosts(legacyQueueRun)) {
      expect(post.body).not.toContain(SECRET);
      expect(post.body).not.toContain(USER);
    }
    // Every share failed (503). The queue keeps the earlier scans under the
    // names without the userinfo. Whether it also holds the new scan depends
    // on which of the shares is answered first, so both are accepted.
    const queued = JSON.parse(legacyQueueRun.pendingText!) as Array<{ name: string }>;
    expect(queued.map((q) => q.name)).toContain(LEGACY_REPO);
    expect(queued.map((q) => q.name)).toContain(EMPTY_USERINFO_REPO);
    for (const q of queued) expect([REPO, LEGACY_REPO, EMPTY_USERINFO_REPO]).toContain(q.name);
    expect(legacyQueueRun.pendingText).not.toContain(EARLIER_FORM_REPO);
    expect(legacyQueueRun.pendingText).not.toContain(SECRET);
    expect(legacyQueueRun.pendingText).not.toContain(USER);
  });

  it('a URL with no userinfo, where a query or a `\\` puts an `@` after the host, is reported as typed', () => {
    expect(fetchPathRuns).toHaveLength(3);
    for (const { typed, requestPath, run: r } of fetchPathRuns) {
      expect(r.status, r.stderr).toBe(2);
      // The HEAD went to the capture server, the host before the `?` or `\`.
      expect(r.requests.map((q) => `${q.method} ${q.url}`)).toContain(`HEAD ${requestPath}`);
      expect(jsonDocument(r.stdout).target).toBe(typed);
      expect(r.stdout + r.stderr).not.toContain('http://evil.example');
      expect(r.stdout + r.stderr).not.toContain('http://1.0.0');
    }
  });

  it('a password that holds a `\\` is removed from a git URL too, as git reads it', () => {
    expect(backslashPasswordRun.gitArgs).toContain(`https://${USER}:${SECRET}\\x@${REPO}.git`);
    const doc = jsonDocument(backslashPasswordRun.stdout);
    expect(doc.url).toBe(SHOWN_URL);
    expect(doc.name).toBe(REPO);
    expect(backslashPasswordRun.stdout + backslashPasswordRun.stderr).not.toContain(SECRET);
    expect(backslashPasswordRun.stdout + backslashPasswordRun.stderr).not.toContain(USER);
  });

  it('a repository git does not find is reported without the userinfo', () => {
    expect(notFoundRun.status, notFoundRun.stderr).toBe(2);
    expect(notFoundRun.gitArgs).toContain(TYPED_URL);
    expect(notFoundRun.stderr).toContain(`Could not clone repository from "${SHOWN_URL}".`);
    expect(notFoundRun.stdout + notFoundRun.stderr).not.toContain(SECRET);
    expect(notFoundRun.stdout + notFoundRun.stderr).not.toContain(USER);
    expect(publishPosts(notFoundRun)).toHaveLength(0);
  });

  it('a URL with userinfo that is fetched is named without it in the Fetching line', () => {
    expect(fetchUserinfoRun.status, fetchUserinfoRun.stderr).toBe(2);
    expect(fetchUserinfoRun.gitArgs).toEqual([]);
    expect(fetchUserinfoRun.stderr).toContain(`Fetching ${base}/pkg.tgz...`);
    expect(fetchUserinfoRun.stdout + fetchUserinfoRun.stderr).not.toContain(SECRET);
    expect(fetchUserinfoRun.stdout + fetchUserinfoRun.stderr).not.toContain(USER);
    expect(publishPosts(fetchUserinfoRun)).toHaveLength(0);
  });

  it('a forge URL with userinfo and no `.git` is cloned, and reported without the userinfo', () => {
    const typed = `https://${USER}:${SECRET}@${REPO}`;
    expect(forgeUserinfoRun.status, forgeUserinfoRun.stderr).toBe(0);
    expect(forgeUserinfoRun.gitArgs[0]).toBe('clone');
    expect(forgeUserinfoRun.gitArgs).toContain(typed);
    const doc = jsonDocument(forgeUserinfoRun.stdout);
    expect(doc.url).toBe(`https://${REPO}`);
    expect(doc.name).toBe(REPO);
    expect(forgeUserinfoRun.stdout + forgeUserinfoRun.stderr).not.toContain(SECRET);
    expect(forgeUserinfoRun.stdout + forgeUserinfoRun.stderr).not.toContain(USER);
  });

  it('a forge URL with a password and no user name, and no `.git`, is cloned, and reported without the password', () => {
    const typed = `https://:${SECRET}@${REPO}`;
    expect(forgePasswordOnlyRun.status, forgePasswordOnlyRun.stderr).toBe(0);
    expect(forgePasswordOnlyRun.gitArgs[0]).toBe('clone');
    expect(forgePasswordOnlyRun.gitArgs).toContain(typed);
    const doc = jsonDocument(forgePasswordOnlyRun.stdout);
    expect(doc.url).toBe(`https://${REPO}`);
    expect(doc.name).toBe(REPO);
    expect(forgePasswordOnlyRun.stdout + forgePasswordOnlyRun.stderr).not.toContain(SECRET);
  });

  it('a forge URL with an `@` and no user name or password, and no `.git`, is cloned, not fetched as a web page', () => {
    const typed = `https://@${REPO}`;
    expect(forgeEmptyUserinfoRun.status, forgeEmptyUserinfoRun.stderr).toBe(0);
    expect(forgeEmptyUserinfoRun.gitArgs[0]).toBe('clone');
    expect(forgeEmptyUserinfoRun.gitArgs).toContain(typed);
    // A fetch would have opened a connection to the forge, which the
    // loopback-only preload records.
    expect(forgeEmptyUserinfoRun.connections.filter((c) => c.includes('gitlab.com'))).toEqual([]);
    const doc = jsonDocument(forgeEmptyUserinfoRun.stdout);
    expect(doc.url).toBe(`https://${REPO}`);
    expect(doc.name).toBe(REPO);
  });

  it('a password with a raw `?` is masked in the error line and the --json target', () => {
    const shown = `https://***@${REPO}.git`;
    expect(questionPasswordRun.status, questionPasswordRun.stderr).toBe(2);
    expect(questionPasswordRun.gitArgs).toContain(`https://${USER}:pa?${SECRET}@${REPO}.git`);
    expect(questionPasswordRun.stderr).toContain(`Could not clone repository from "${shown}".`);
    expect(jsonDocument(questionPasswordRun.stdout).target).toBe(shown);
    expect(questionPasswordRun.stdout + questionPasswordRun.stderr).not.toContain(SECRET);
    expect(questionPasswordRun.stdout + questionPasswordRun.stderr).not.toContain(USER);
  });

  it('harness: a failed clone of a forge URL with no user name or password is reported with the error line of the git stand-in', () => {
    expect(forgeNoUserinfoFailedRun.status, forgeNoUserinfoFailedRun.stderr).toBe(2);
    expect(forgeNoUserinfoFailedRun.gitArgs).toContain(`https://${REPO}`);
    // The stand-in quotes the URL from its first `@` on, here the whole URL.
    expect(forgeNoUserinfoFailedRun.stderr).toContain(`fatal: unable to access 'https://${REPO}/': The requested URL returned error: 403`);
  });

  it('a forge URL with no `.git` and an email address as its user name, two `@` before the host, is not handed to git', () => {
    const output = forgeEmailUserRun.stdout + forgeEmailUserRun.stderr;
    expect(forgeEmailUserRun.status, forgeEmailUserRun.stderr).toBe(2);
    // git would end the user name at the first `@` and quote the rest,
    // password included, in its error line, as the stand-in does.
    expect(forgeEmailUserRun.gitArgs).toEqual([]);
    expect(forgeEmailUserRun.stderr).toContain(`Fetching https://${REPO}...`);
    expect(output).not.toContain(SECRET);
    expect(output).not.toContain(USER);
    expect(output).not.toContain('example.com');
    // `fetch` refuses the URL before it opens a connection.
    expect(forgeEmailUserRun.connections.filter((c) => c.includes('gitlab.com'))).toEqual([]);
    expect(publishPosts(forgeEmailUserRun)).toHaveLength(0);
  });

  it('a forge URL with no `.git` and a raw `@` in its password is not handed to git either', () => {
    const output = forgeAtPasswordRun.stdout + forgeAtPasswordRun.stderr;
    expect(forgeAtPasswordRun.status, forgeAtPasswordRun.stderr).toBe(2);
    expect(forgeAtPasswordRun.gitArgs).toEqual([]);
    expect(jsonDocument(forgeAtPasswordRun.stdout).target).toBe(`https://${REPO}`);
    expect(output).not.toContain(SECRET);
    expect(output).not.toContain(USER);
    expect(forgeAtPasswordRun.connections.filter((c) => c.includes('gitlab.com'))).toEqual([]);
  });

  it('a failed clone of a forge URL with a user name and no `.git` is reported without git\'s error lines, which can quote the user name', () => {
    const typed = `https://${USER}@${REPO}`;
    const output = forgeUserNameQuotedRun.stdout + forgeUserNameQuotedRun.stderr;
    expect(forgeUserNameQuotedRun.status, forgeUserNameQuotedRun.stderr).toBe(2);
    expect(forgeUserNameQuotedRun.gitArgs).toContain(typed);
    expect(forgeUserNameQuotedRun.stderr).toContain(`Could not clone repository from "https://${REPO}".`);
    expect(forgeUserNameQuotedRun.stderr).not.toContain('could not read Password');
    expect(jsonDocument(forgeUserNameQuotedRun.stdout).target).toBe(`https://${REPO}`);
    expect(output).not.toContain(USER);
  });

  it('harness: a failed clone of a `.git` URL with no user name or password is reported with the error line of the git stand-in', () => {
    expect(gitSuffixNoUserinfoFailedRun.status, gitSuffixNoUserinfoFailedRun.stderr).toBe(2);
    expect(gitSuffixNoUserinfoFailedRun.gitArgs).toContain(SHOWN_URL);
    expect(gitSuffixNoUserinfoFailedRun.stderr).toContain(`--single-branch ${SHOWN_URL} `);
    expect(gitSuffixNoUserinfoFailedRun.stderr).toContain(`fatal: unable to access '${SHOWN_URL}/': The requested URL returned error: 403`);
  });

  it('a failed clone of a `.git` URL with an email address as its user name is reported without git\'s error lines, which can quote the password', () => {
    const typed = `https://${USER}@example.com:${SECRET}@${REPO}.git`;
    const output = gitSuffixEmailUserRun.stdout + gitSuffixEmailUserRun.stderr;
    expect(gitSuffixEmailUserRun.status, gitSuffixEmailUserRun.stderr).toBe(2);
    // A URL that ends in `.git` is handed to git with two `@` before the
    // host, and the stand-in quotes it from the first one on, as git does.
    expect(gitSuffixEmailUserRun.gitArgs).toContain(typed);
    expect(gitSuffixEmailUserRun.stderr).toContain(`Could not clone repository from "${SHOWN_URL}".`);
    expect(gitSuffixEmailUserRun.stderr).not.toContain('unable to access');
    expect(jsonDocument(gitSuffixEmailUserRun.stdout).target).toBe(SHOWN_URL);
    expect(output).not.toContain(SECRET);
    expect(output).not.toContain(USER);
    expect(output).not.toContain('example.com');
    expect(publishPosts(gitSuffixEmailUserRun)).toHaveLength(0);
  });

  it('a failed clone of a `.git` URL with a user name is reported without git\'s error lines, which can quote the user name', () => {
    const output = gitSuffixUserNameQuotedRun.stdout + gitSuffixUserNameQuotedRun.stderr;
    expect(gitSuffixUserNameQuotedRun.status, gitSuffixUserNameQuotedRun.stderr).toBe(2);
    expect(gitSuffixUserNameQuotedRun.gitArgs).toContain(`https://${USER}@${REPO}.git`);
    expect(gitSuffixUserNameQuotedRun.stderr).toContain(`Could not clone repository from "${SHOWN_URL}".`);
    expect(gitSuffixUserNameQuotedRun.stderr).not.toContain('could not read Password');
    expect(output).not.toContain(USER);
  });
});
