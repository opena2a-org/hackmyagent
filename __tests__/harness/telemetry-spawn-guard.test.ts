/**
 * A test that starts the CLI with usage telemetry on fails, however its source
 * spells the start (#963).
 *
 * The guard of __tests__/helpers/telemetry-spawn-guard.ts is installed by
 * vitest.setup.ts for every test file and reads each child process as it
 * starts: the real command, arguments and environment. This file installs
 * nothing itself, so every refusal below is the suite's own guard at work.
 *
 * One table of routes carries the proof. Each row starts the built CLI a
 * different way, with an environment that replaces the worker's and names no
 * marker and no OPENA2A_TELEMETRY: through `budget.run` of
 * helpers/spawn-budget.ts, with its argument list held in a variable, through
 * a promisified execFile, through each entry point of node:child_process
 * reached as a named import, a default import and a `require`, and through
 * the transports the suite hands a command to. Every row must be refused
 * before the process starts, and the same row with OPENA2A_TELEMETRY=off
 * must run.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import cpDefault, {
  exec, execFile, execFileSync, execSync, fork, spawn, spawnSync,
  type ChildProcess,
} from 'node:child_process';
import * as cpNamespace from 'node:child_process';
import { chmodSync, existsSync, symlinkSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { promisify } from 'node:util';
import crossSpawn from 'cross-spawn';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { createSpawnBudget } from '../helpers/spawn-budget';
import { tempDir } from '../helpers/temp-dir';
import {
  childKind, ENTRY_POINTS, LOOPBACK, MEASURES_THE_EVENT, outstandingRefusals, refusalOf, refusedBy,
  telemetryOn, type Child,
} from '../helpers/telemetry-spawn-guard';
import { CI_MARKERS, TEST_RUNNER_MARKERS } from '../../src/telemetry/automation';

beforeAll(assertDistFresh);

const REPO_ROOT = path.resolve(__dirname, '..', '..');
const DISCARD = 'http://127.0.0.1:9';
const SELF = '__tests__/harness/telemetry-spawn-guard.test.ts';
const cpRequired = createRequire(__filename)('child_process') as typeof import('node:child_process');
const execP = promisify(exec);
const execFileP = promisify(execFile);
const budget = createSpawnBudget();

/** An environment that replaces the worker's: no marker, no telemetry choice, no telemetry address. */
function replaced(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  return {
    PATH: process.env.PATH ?? '',
    HOME: tempDir('hma-963-guard-home-'),
    XDG_CONFIG_HOME: tempDir('hma-963-guard-xdg-'),
    NO_COLOR: '1',
    ...extra,
  };
}

/** Wait for an asynchronous child to end, and say whether it ran to a clean exit. */
function ended(child: ChildProcess): Promise<boolean> {
  return new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('close', (code) => resolve(code === 0));
  });
}

const q = (s: string): string => `'${s.replace(/'/g, `'\\''`)}'`;

/**
 * Each way a test of this suite can start the CLI. A row starts
 * `dist/cli.js --version` with `env` and resolves true when it exited 0.
 */
const ROUTES: readonly { name: string; start: (env: NodeJS.ProcessEnv) => boolean | Promise<boolean> }[] = [
  {
    name: 'budget.run of helpers/spawn-budget.ts',
    start: (env) => budget.run(process.execPath, [CLI, '--version'], { env }).status === 0,
  },
  {
    name: 'spawnSync with its argument list held in a variable',
    start: (env) => {
      const argv = [CLI];
      argv.push('--version');
      const options = { env, encoding: 'utf8' as const };
      return spawnSync(process.execPath, argv, options).status === 0;
    },
  },
  {
    name: 'a promisified execFile',
    start: async (env) => (await execFileP(process.execPath, [CLI, '--version'], { env })).stdout.trim() !== '',
  },
  {
    name: 'a promisified exec',
    start: async (env) => (await execP(`${q(process.execPath)} ${q(CLI)} --version`, { env })).stdout.trim() !== '',
  },
  { name: 'spawn, a named import', start: (env) => ended(spawn(process.execPath, [CLI, '--version'], { env, stdio: 'ignore' })) },
  { name: 'spawnSync, a named import', start: (env) => spawnSync(process.execPath, [CLI, '--version'], { env }).status === 0 },
  {
    name: 'exec, a named import',
    start: (env) => ended(exec(`${q(process.execPath)} ${q(CLI)} --version`, { env })),
  },
  {
    name: 'execSync, a named import',
    start: (env) => execSync(`${q(process.execPath)} ${q(CLI)} --version`, { env, stdio: 'pipe' }).length > 0,
  },
  { name: 'execFile, a named import', start: (env) => ended(execFile(process.execPath, [CLI, '--version'], { env })) },
  {
    name: 'execFileSync, a named import',
    start: (env) => execFileSync(process.execPath, [CLI, '--version'], { env, stdio: 'pipe' }).length > 0,
  },
  { name: 'fork, a named import', start: (env) => ended(fork(CLI, ['--version'], { env, stdio: 'ignore' })) },
  { name: 'the default import', start: (env) => cpDefault.spawnSync(process.execPath, [CLI, '--version'], { env }).status === 0 },
  { name: 'the namespace import', start: (env) => cpNamespace.execFileSync(process.execPath, [CLI, '--version'], { env, stdio: 'pipe' }).length > 0 },
  { name: 'require("child_process")', start: (env) => cpRequired.spawnSync(process.execPath, [CLI, '--version'], { env }).status === 0 },
  {
    name: 'a reference to spawn taken from the module and called later',
    start: (env) => {
      const { spawn: taken } = cpRequired;
      return ended(taken(process.execPath, [CLI, '--version'], { env, stdio: 'ignore' }));
    },
  },
  {
    name: 'the CLI under another name: a link to dist/cli.js',
    start: (env) => {
      const link = path.join(tempDir('hma-963-guard-link-'), 'tool.js');
      symlinkSync(CLI, link);
      return spawnSync(process.execPath, [link, '--version'], { env }).status === 0;
    },
  },
  {
    name: 'a path relative to the child\'s working directory',
    start: (env) => spawnSync(process.execPath, [path.join('dist', 'cli.js'), '--version'], { env, cwd: REPO_ROOT }).status === 0,
  },
  {
    name: 'a line of shell handed to sh -c',
    start: (env) => spawnSync('sh', ['-c', `${q(process.execPath)} ${q(CLI)} --version`], { env }).status === 0,
  },
  {
    name: 'node -e, which requires the CLI',
    start: (env) => spawnSync(process.execPath, ['-e', `process.argv.push('--version'); require(${JSON.stringify(CLI)})`], { env }).status === 0,
  },
  { name: 'cross-spawn', start: (env) => ended(crossSpawn(process.execPath, [CLI, '--version'], { env, stdio: 'ignore' })) },
  { name: 'cross-spawn, synchronous', start: (env) => crossSpawn.sync(process.execPath, [CLI, '--version'], { env }).status === 0 },
  {
    name: 'StdioClientTransport of the MCP SDK',
    start: async (env) => {
      const transport = new StdioClientTransport({
        command: process.execPath,
        args: [CLI, '--version'],
        env: env as Record<string, string>,
        stderr: 'ignore',
      });
      const closed = new Promise<void>((resolve) => { transport.onclose = () => resolve(); });
      await transport.start();
      await closed;
      return true;
    },
  },
];

describe('a start of the CLI with usage telemetry on is refused as it happens (#963)', { timeout: 300_000 }, () => {
  it('the suite\'s setup put the guard in front of every entry point of node:child_process', () => {
    for (const name of ENTRY_POINTS) {
      expect(cpNamespace[name], `${name}, namespace import`).toBe(cpRequired[name]);
      expect(cpDefault[name], `${name}, default import`).toBe(cpRequired[name]);
    }
    expect([spawn, spawnSync, exec, execSync, execFile, execFileSync, fork])
      .toEqual(ENTRY_POINTS.map((name) => cpRequired[name]));
  });

  it.each(ROUTES)('$name: refused with a replaced environment that names no marker and no OPENA2A_TELEMETRY', async ({ start }) => {
    const refused = await refusedBy(() => start(replaced()));
    expect(refused.map((r) => r.testFile)).toEqual([SELF]);
    expect(refused[0].why).toMatch(/with usage telemetry on/);
  });

  // Telemetry turned on beside a marker is on, and the marker does not make it
  // quiet. The environment names its loopback address in the same object, as
  // suite-sends-no-telemetry.test.ts asks of every test that turns telemetry
  // on, so from this listed file the start runs; what the guard answers for
  // that environment from a file that is not listed is read in the test below.
  it.each(ROUTES)('$name: telemetry turned on beside a marker, with a loopback address, runs from this listed file', async ({ start }) => {
    const before = outstandingRefusals().length;
    expect(await start(replaced({ VITEST: 'true', OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DISCARD }))).toBe(true);
    expect(outstandingRefusals().length).toBe(before);
  });

  it('telemetry turned on beside a marker is read as on: the same start is refused from a file that is not listed', () => {
    const child: Child = {
      via: 'spawnSync',
      file: process.execPath,
      args: [CLI, '--version'],
      env: replaced({ VITEST: 'true', OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DISCARD }),
      cwd: REPO_ROOT,
      shell: false,
    };
    expect(telemetryOn(child.env)).toBe(true);
    expect(refusalOf(child, SELF)).toBeUndefined();
    expect(refusalOf(child, '__tests__/cli/some-other.test.ts')).toMatch(/OPENA2A_TELEMETRY=on/);
    // The marker alone, without the choice, keeps the same start quiet.
    const { OPENA2A_TELEMETRY: _choice, ...markerOnly } = child.env;
    expect(telemetryOn(markerOnly)).toBe(false);
    expect(refusalOf({ ...child, env: markerOnly }, '__tests__/cli/some-other.test.ts')).toBeUndefined();
  });

  it.each(ROUTES)('$name: the same start with OPENA2A_TELEMETRY=off runs (the control)', async ({ start }) => {
    const before = outstandingRefusals().length;
    expect(await start(replaced({ OPENA2A_TELEMETRY: 'off' }))).toBe(true);
    expect(outstandingRefusals().length).toBe(before);
  });

  it.each(ROUTES)('$name: the same start with a test-runner marker runs (the control)', async ({ start }) => {
    const before = outstandingRefusals().length;
    expect(await start(replaced({ VITEST: 'true' }))).toBe(true);
    expect(outstandingRefusals().length).toBe(before);
  });

  it('a start with no `env`, which inherits the worker\'s environment, runs; with telemetry turned on in the worker it is refused', async () => {
    expect(spawnSync(process.execPath, [CLI, '--version']).status).toBe(0);
    const had = process.env.OPENA2A_TELEMETRY;
    const hadUrl = process.env.OPENA2A_TELEMETRY_URL;
    process.env.OPENA2A_TELEMETRY = 'on';
    process.env.OPENA2A_TELEMETRY_URL = 'https://telemetry.invalid/';
    try {
      const refused = await refusedBy(() => spawnSync(process.execPath, [CLI, '--version']));
      expect(refused).toHaveLength(1);
      expect(refused[0].why).toMatch(/not a loopback address/);
    } finally {
      if (had === undefined) delete process.env.OPENA2A_TELEMETRY;
      else process.env.OPENA2A_TELEMETRY = had;
      process.env.OPENA2A_TELEMETRY_URL = hadUrl;
    }
  });

  it('a refusal the test catches stays on the file\'s account, which fails the file when it ends', async () => {
    const before = outstandingRefusals().length;
    const refused = await refusedBy(() => {
      try {
        spawnSync(process.execPath, [CLI, '--version'], { env: replaced() });
      } catch {
        // A test that swallows what its spawn throws.
      }
      expect(outstandingRefusals().length).toBe(before + 1);
    });
    expect(refused).toHaveLength(1);
    expect(outstandingRefusals().length).toBe(before);
  });

  it('a child that is not the CLI is not the guard\'s business, whatever its environment', () => {
    const before = outstandingRefusals().length;
    expect(spawnSync('/usr/bin/true', [], { env: replaced() }).error).toBeUndefined();
    expect(spawnSync('/bin/sh', ['-c', 'exit 0'], { env: replaced() }).status).toBe(0);
    expect(spawnSync(process.execPath, ['-e', 'process.exit(0)'], { env: replaced() }).status).toBe(0);
    // The checkout's own folder, which may be named like the bin, is an argument here.
    expect(spawnSync('/bin/ls', [REPO_ROOT], { env: replaced() }).status).toBe(0);
    expect(outstandingRefusals().length).toBe(before);
  });
});

describe('the guard reads an environment as the CLI does (#963)', { timeout: 300_000 }, () => {
  /** The Telemetry line the built CLI prints for `env`, with its events kept on this machine. */
  function cliSays(env: NodeJS.ProcessEnv): string {
    const r = spawnSync(process.execPath, [CLI, '--version'], {
      encoding: 'utf8',
      env: replaced({ ...env, OPENA2A_TELEMETRY_URL: DISCARD }),
    });
    return /Telemetry: (on|off)/.exec(r.stderr ?? '')?.[1] ?? `no Telemetry line: ${r.stderr}`;
  }

  const ENVIRONMENTS: readonly NodeJS.ProcessEnv[] = [
    {},
    ...[...CI_MARKERS, ...TEST_RUNNER_MARKERS].map((name) => ({ [name]: '1' })),
    { CI: 'false' },
    { CI: '0' },
    { CI: '' },
    { NODE_ENV: 'test' },
    { NODE_ENV: 'production' },
    ...['off', '0', 'false', 'no', 'OFF', 'on', '1', 'true', 'yes', '', 'maybe'].map((v) => ({ OPENA2A_TELEMETRY: v })),
    ...['on', '1', 'true', 'yes', 'off', 'maybe'].map((v) => ({ VITEST: 'true', OPENA2A_TELEMETRY: v })),
    { DO_NOT_TRACK: '1' },
    { DO_NOT_TRACK: '1', OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DISCARD },
    { DO_NOT_TRACK: '0' },
    { DO_NOT_TRACK: '0', CI: 'true', OPENA2A_TELEMETRY: 'on', OPENA2A_TELEMETRY_URL: DISCARD },
  ];

  it.each(ENVIRONMENTS.map((env) => ({ env, label: JSON.stringify(env) })))('$label', ({ env }) => {
    // This file is listed, and the address is a loopback one, so the "on" rows run.
    expect(telemetryOn(env) ? 'on' : 'off').toBe(cliSays(env));
  });

  it('the table has rows of both answers', () => {
    const answers = new Set(ENVIRONMENTS.map((env) => telemetryOn(env)));
    expect([...answers].sort()).toEqual([false, true]);
  });
});

describe('only a listed file starts the CLI with telemetry on, and only to a loopback address (#963)', () => {
  const on = (url: string | undefined): Child => ({
    via: 'spawnSync',
    file: process.execPath,
    args: [CLI, 'secure', '.'],
    env: { PATH: '/usr/bin', ...(url === undefined ? {} : { OPENA2A_TELEMETRY_URL: url }) },
    cwd: REPO_ROOT,
    shell: false,
  });

  it('each listed file exists and says why', () => {
    expect(MEASURES_THE_EVENT.length).toBeGreaterThan(0);
    expect(new Set(MEASURES_THE_EVENT.map((e) => e.file)).size).toBe(MEASURES_THE_EVENT.length);
    for (const entry of MEASURES_THE_EVENT) {
      expect(existsSync(path.join(REPO_ROOT, entry.file)), entry.file).toBe(true);
      expect(entry.why.trim().length, entry.file).toBeGreaterThan(20);
    }
  });

  it.each(MEASURES_THE_EVENT.map((e) => e.file))('%s: let through with a loopback address, refused with any other and with none', (file) => {
    for (const url of ['http://127.0.0.1:9', 'http://localhost:4318/v1', 'http://[::1]:9/']) {
      expect(LOOPBACK.test(url)).toBe(true);
      expect(refusalOf(on(url), file), url).toBeUndefined();
    }
    for (const url of [undefined, '', 'https://api.oa2a.org/api/v1/telemetry', 'http://127.0.0.1.example.org/', 'http://localhost.example.org:9']) {
      expect(refusalOf(on(url), file), String(url)).toMatch(/not a loopback address/);
    }
  });

  it.each(MEASURES_THE_EVENT.map((e) => e.file))('%s: let through when every request goes to a loopback proxy, refused when one could pass it by', (file) => {
    const proxied: NodeJS.ProcessEnv = {
      HTTP_PROXY: 'http://127.0.0.1:8080', HTTPS_PROXY: 'http://127.0.0.1:8080',
      http_proxy: 'http://127.0.0.1:8080', https_proxy: 'http://127.0.0.1:8080',
      NO_PROXY: '', no_proxy: '', NODE_USE_ENV_PROXY: '1',
    };
    const withEnv = (env: NodeJS.ProcessEnv): Child => ({ ...on(undefined), env: { PATH: '/usr/bin', ...env } });
    expect(refusalOf(withEnv(proxied), file)).toBeUndefined();
    const { NODE_USE_ENV_PROXY: _told, ...notTold } = proxied;
    const { HTTPS_PROXY: _https, https_proxy: _httpsLower, ...plainOnly } = proxied;
    for (const leaky of [
      notTold,
      plainOnly,
      { ...proxied, NO_PROXY: 'api.oa2a.org' },
      { ...proxied, no_proxy: '*' },
      { ...proxied, HTTPS_PROXY: 'http://proxy.example.org:8080' },
      { ...proxied, https_proxy: 'http://proxy.example.org:8080' },
      { ...proxied, http_proxy: 'http://proxy.example.org:8080' },
      { ...proxied, NODE_USE_ENV_PROXY: '0' },
    ]) {
      expect(refusalOf(withEnv(leaky), file), JSON.stringify(leaky)).toMatch(/not a loopback address/);
    }
    expect(refusalOf(withEnv(proxied), '__tests__/cli/some-other.test.ts')).toMatch(/with usage telemetry on/);
  });

  it('a file that is not listed is refused whatever the address', () => {
    for (const url of [undefined, 'http://127.0.0.1:9']) {
      expect(refusalOf(on(url), '__tests__/cli/some-other.test.ts')).toMatch(/with usage telemetry on/);
      expect(refusalOf(on(url), '(no test file)')).toMatch(/with usage telemetry on/);
    }
  });

  it('this file\'s own start with telemetry on and a loopback address runs, and without the address is refused', async () => {
    const r = spawnSync(process.execPath, [CLI, '--version'], { encoding: 'utf8', env: replaced({ OPENA2A_TELEMETRY_URL: DISCARD }) });
    expect(r.stderr).toMatch(/Telemetry: on/);
    const refused = await refusedBy(() => spawnSync(process.execPath, [CLI, '--version'], { env: replaced() }));
    expect(refused).toHaveLength(1);
  });
});

describe('what the guard takes for the CLI is read from the real command and arguments (#963)', () => {
  const child = (file: string, args: string[], more: Partial<Child> = {}): Child => ({
    via: 'spawnSync', file, args, env: {}, cwd: REPO_ROOT, shell: false, ...more,
  });

  const KINDS: readonly { name: string; child: Child; kind: 'cli' | 'node' | 'other' }[] = [
    { name: 'node and the built CLI', child: child(process.execPath, [CLI, 'secure', '.']), kind: 'cli' },
    { name: 'node, flags, then the CLI', child: child('node', ['--no-warnings', '--max-old-space-size=512', CLI]), kind: 'cli' },
    { name: 'a relative path', child: child('node', ['dist/cli.js']), kind: 'cli' },
    { name: 'a relative path from another folder', child: child('node', ['../dist/cli.js'], { cwd: path.join(REPO_ROOT, 'src') }), kind: 'cli' },
    { name: 'the CLI of an installed copy', child: child('node', ['/tmp/x/node_modules/hackmyagent/dist/cli.js']), kind: 'cli' },
    { name: 'the source entry under tsx', child: child('npx', ['tsx', 'src/cli.ts', 'secure']), kind: 'cli' },
    { name: 'the bin name', child: child('hackmyagent', ['secure']), kind: 'cli' },
    { name: 'the bin under npx', child: child('npx', ['hackmyagent', 'secure']), kind: 'cli' },
    { name: 'the bin under npx with a version', child: child('npx', ['--yes', 'hackmyagent@latest', 'secure'], { shell: true }), kind: 'cli' },
    { name: 'the CLI as the command itself', child: child(CLI, ['--version']), kind: 'cli' },
    { name: 'fork of the CLI', child: child(CLI, ['--version'], { via: 'fork' }), kind: 'cli' },
    { name: 'a line of shell', child: child(`node ${CLI} secure . | head -1`, [], { via: 'execSync', shell: true }), kind: 'cli' },
    { name: 'a line of shell that calls the bin', child: child('cd /tmp && hackmyagent secure .', [], { via: 'exec', shell: true }), kind: 'cli' },
    { name: 'sh -c', child: child('sh', ['-c', `"${process.execPath}" "${CLI}" --version`]), kind: 'cli' },
    { name: 'node -e that requires it', child: child('node', ['-e', `require('${CLI}')`]), kind: 'cli' },
    { name: 'a Node script', child: child(process.execPath, ['__tests__/helpers/scan-driver.cjs']), kind: 'node' },
    { name: 'fork of a script', child: child('worker.js', [], { via: 'fork' }), kind: 'node' },
    { name: 'npm', child: child('npm', ['pack']), kind: 'node' },
    { name: 'a line of shell that runs node', child: child('node build.js && echo done', [], { via: 'execSync', shell: true }), kind: 'node' },
    { name: 'git', child: child('git', ['status']), kind: 'other' },
    { name: 'git in the checkout, whose folder is named like the bin', child: child('git', ['-C', REPO_ROOT, 'status']), kind: 'other' },
    { name: 'tar', child: child('tar', ['-xzf', 'a.tgz']), kind: 'other' },
    { name: 'a line of shell that names neither', child: child('ls -la | wc -l', [], { via: 'execSync', shell: true }), kind: 'other' },
    { name: 'a shell script', child: child('/bin/bash', ['docs/vhs/record.sh', '--dry-run']), kind: 'other' },
    { name: 'the package\'s name in an address and a file name', child: child('bash', ['-c', 'curl https://registry.npmjs.org/hackmyagent/-/hackmyagent-1.0.0.tgz -o Formula/hackmyagent.rb; git clone https://github.com/opena2a-org/hackmyagent']), kind: 'other' },
    { name: 'ls', child: child('/bin/ls', ['-la']), kind: 'other' },
  ];

  it.each(KINDS)('$name', ({ child: c, kind }) => {
    expect(childKind(c)).toBe(kind);
  });

  it('a bin name is the file the child\'s own PATH holds: a stub is let be, a link to the CLI is refused, a name it does not hold is refused', async () => {
    const stubs = tempDir('hma-963-guard-stubs-');
    writeFileSync(path.join(stubs, 'hackmyagent'), '#!/bin/sh\nexit 0\n');
    chmodSync(path.join(stubs, 'hackmyagent'), 0o755);
    const before = outstandingRefusals().length;
    const env = (bin: string): NodeJS.ProcessEnv => ({ PATH: `${bin}:/usr/bin:/bin`, HOME: tempDir('hma-963-guard-home-') });
    expect(spawnSync('hackmyagent', ['secure', '.'], { env: env(stubs) }).status).toBe(0);
    expect(spawnSync('/bin/sh', ['-c', 'hackmyagent secure .'], { env: env(stubs) }).status).toBe(0);
    expect(outstandingRefusals().length).toBe(before);

    const links = tempDir('hma-963-guard-bin-');
    symlinkSync(CLI, path.join(links, 'hackmyagent'));
    const empty = tempDir('hma-963-guard-empty-');
    for (const bin of [links, empty]) {
      expect(await refusedBy(() => spawnSync('hackmyagent', ['--version'], { env: env(bin) })), bin).toHaveLength(1);
      expect(await refusedBy(() => spawnSync('/bin/sh', ['-c', 'hackmyagent --version'], { env: env(bin) })), bin).toHaveLength(1);
      expect(await refusedBy(() => execSync('hackmyagent --version', { env: env(bin), stdio: 'pipe' })), bin).toHaveLength(1);
    }
  });

  it('a line of shell that sets a telemetry variable for the CLI itself is refused, whatever the environment it is handed', () => {
    const lines = [
      `OPENA2A_TELEMETRY=on node ${CLI} secure .`,
      `env -i PATH=/usr/bin node ${CLI} secure .`,
      `env -u VITEST node ${CLI} secure .`,
      `unset CI; node ${CLI} secure .`,
      `VITEST= node ${CLI} secure .`,
    ];
    for (const line of lines) {
      const c = child(line, [], { via: 'execSync', shell: true, env: { VITEST: 'true', OPENA2A_TELEMETRY: 'off' } });
      expect(refusalOf(c, SELF), line).toMatch(/line of shell that sets or removes a telemetry variable/);
      const viaSh = child('sh', ['-c', line], { env: { VITEST: 'true' } });
      expect(refusalOf(viaSh, SELF), line).toMatch(/line of shell that sets or removes a telemetry variable/);
    }
    for (const line of [`node ${CLI} secure . --format=json`, `set -e; export TAP=x; unset TAP; env -u DIR node ${CLI} secure .`]) {
      const plain = child(line, [], { via: 'execSync', shell: true, env: { VITEST: 'true' } });
      expect(refusalOf(plain, SELF), line).toBeUndefined();
    }
  });
});
