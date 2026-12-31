/**
 * No test starts the CLI with usage telemetry on, read at run time (#963).
 *
 * vitest.setup.ts installs this for every test file. It stands in front of
 * each way `node:child_process` starts a process (spawn, spawnSync, exec,
 * execSync, execFile, execFileSync, fork, the promisified exec and execFile,
 * and `ChildProcess.prototype.spawn`, which every asynchronous start goes
 * through), and reads what the child is really given: its command, its
 * arguments and its environment, after every helper, variable, spread and
 * default has been applied. How the test's source spells the call decides
 * nothing.
 *
 * A child that is the CLI, with an environment the CLI reads as "telemetry
 * on", is refused: the call throws
 * before the process starts, the refusal is kept, and the file fails in the
 * `afterAll` of vitest.setup.ts even when the test caught the throw.
 *
 * The one exception is a file listed in MEASURES_THE_EVENT, each with its
 * reason, and only while the child's own environment keeps the event on this
 * machine: OPENA2A_TELEMETRY_URL is a loopback address, or every request of
 * the child is routed to a proxy on one.
 *
 * Pinned by __tests__/harness/telemetry-spawn-guard.test.ts.
 */
import { createRequire, syncBuiltinESMExports } from 'node:module';
import { closeSync, existsSync, openSync, readSync, realpathSync, statSync } from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import { automationOptOut, CI_MARKERS, TEST_RUNNER_MARKERS } from '../../src/telemetry/automation';

const REPO_ROOT = path.resolve(__dirname, '..', '..');
const BUILT_CLI = path.join(REPO_ROOT, 'dist', 'cli.js');

/** `OPENA2A_TELEMETRY` values the pinned SDK and the CLI read as off. */
const OPT_OUT: ReadonlySet<string> = new Set(['off', '0', 'false', 'no']);

export const LOOPBACK = /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(\/|$)/;

/**
 * The test files that may start the CLI with usage telemetry on, and why.
 * A file here is still refused when the child's environment does not keep the
 * event on this machine (`keptOnThisMachine`).
 */
export const MEASURES_THE_EVENT: readonly { file: string; why: string }[] = [
  {
    file: '__tests__/cli/exit-event-emission.test.ts',
    why: 'It counts the usage events a run builds.',
  },
  {
    file: '__tests__/cli/telemetry-on-findings.test.ts',
    why: 'It reads what a run with telemetry on prints beside its findings.',
  },
  {
    file: '__tests__/cli/telemetry-disclosure-not-anonymous.test.ts',
    why: 'It reads what --help and --version disclose with telemetry on, off and unset.',
  },
  {
    file: '__tests__/cli/version-stream-split.test.ts',
    why: 'It reads the Telemetry line --version and --help print when telemetry is on.',
  },
  {
    file: '__tests__/docs/agents-md.test.ts',
    why: 'It counts what a run on a developer\'s machine sends, usage events on, against the table AGENTS.md prints.',
  },
  {
    file: '__tests__/mcp/stdio-confinement-witness.test.ts',
    why: 'It starts the server as a host does, telemetry as shipped, and witnesses what the session reads and writes.',
  },
  {
    file: '__tests__/mcp/stdio-egress-witness.test.ts',
    why: 'It runs the session as shipped behind its own logging proxy, and fails on any request the session makes, a usage event among them.',
  },
  {
    file: '__tests__/harness/suite-sends-no-telemetry.test.ts',
    why: 'It shows the instrument sees an event: the same run with and without the markers, and with OPENA2A_TELEMETRY=on.',
  },
  {
    file: '__tests__/harness/telemetry-spawn-guard.test.ts',
    why: 'It shows a listed file is let through with a loopback address and refused without one.',
  },
];

/**
 * Whether what a child started with `env` sends stays on this machine: its
 * usage events go to a loopback address, or every request it makes is routed
 * to a proxy on one (both proxy variables, nothing exempted, and Node told to
 * follow them).
 */
export function keptOnThisMachine(env: NodeJS.ProcessEnv): boolean {
  if (LOOPBACK.test(env.OPENA2A_TELEMETRY_URL ?? '')) return true;
  const proxy = (upper: string): string => env[upper] ?? env[upper.toLowerCase()] ?? '';
  return env.NODE_USE_ENV_PROXY === '1'
    && LOOPBACK.test(proxy('HTTP_PROXY')) && LOOPBACK.test(proxy('HTTPS_PROXY'))
    && LOOPBACK.test(env.http_proxy ?? proxy('HTTP_PROXY')) && LOOPBACK.test(env.https_proxy ?? proxy('HTTPS_PROXY'))
    && !env.NO_PROXY && !env.no_proxy;
}

/** Whether the CLI, started with `env`, would send a usage event. */
export function telemetryOn(env: NodeJS.ProcessEnv): boolean {
  if (automationOptOut(env)) return false;
  return !OPT_OUT.has(env.OPENA2A_TELEMETRY?.trim().toLowerCase() ?? '');
}

export type ChildKind = 'cli' | 'node' | 'other';

const CLI_FILE = /(^|[\\/\s"'`=(])cli\.[cm]?[jt]s(?=$|[\s"'`);,])/;
const BIN_NAME = /^hackmyagent(@[^\\/]*)?(\.cmd|\.ps1)?$/;
const NODE_NAME = /^(node|nodejs|tsx|ts-node|npx|npm|pnpm|yarn|bun|deno)(\.exe|\.cmd)?$/i;
const SHELL_NAME = /^(sh|bash|zsh|dash|ksh|fish|env|cmd|cmd\.exe|powershell|powershell\.exe|pwsh)$/i;
const SHELL_BREAK = /[\s"'`;&|()=<>]+/;

let builtCliReal: string | undefined;
let nodeReal: string | undefined;

/**
 * What the file at `file` runs, read from the file itself: the CLI, Node, or
 * neither. A script counts as Node when it names node (a bin wrapper, npm's
 * launcher); a file that is no script is taken for a build of what it is
 * named after.
 */
function runs(file: string): ChildKind {
  let real: string;
  try {
    real = realpathSync(file);
    builtCliReal ??= existsSync(BUILT_CLI) ? realpathSync(BUILT_CLI) : '';
    nodeReal ??= realpathSync(process.execPath);
  } catch {
    return 'cli';
  }
  if (real === builtCliReal || CLI_FILE.test(real)) return 'cli';
  if (real === nodeReal) return 'node';
  let head = '';
  try {
    const fd = openSync(real, 'r');
    try {
      const buf = Buffer.alloc(4096);
      head = buf.toString('latin1', 0, readSync(fd, buf, 0, buf.length, 0));
    } finally {
      closeSync(fd);
    }
  } catch {
    return 'cli';
  }
  if (!head.startsWith('#!')) return 'node';
  if (CLI_FILE.test(head)) return 'cli';
  return /(^|[^A-Za-z])node(?![A-Za-z])/.test(head) ? 'node' : 'other';
}

/** The file a command word of the child stands for: a path against its folder, a bare name on its PATH. */
function fileOf(word: string, child: Child): string | 'folder' | undefined {
  if (/[\\/]/.test(word)) {
    const resolved = path.resolve(child.cwd, word);
    try {
      return statSync(resolved).isDirectory() ? 'folder' : resolved;
    } catch {
      return undefined;
    }
  }
  for (const dir of (child.env.PATH ?? child.env.Path ?? '').split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(path.resolve(child.cwd, dir), word);
    try {
      if (statSync(candidate).isFile()) return candidate;
    } catch { /* not in this folder */ }
  }
  return undefined;
}

export interface Child {
  /** The entry point the test called, e.g. `spawnSync`. */
  via: string;
  file: string;
  args: readonly string[];
  env: NodeJS.ProcessEnv;
  cwd: string;
  /** The command is a line of shell, which can set variables this guard does not read. */
  shell: boolean;
}

function shellLine(child: Child): boolean {
  return child.shell || SHELL_NAME.test(path.basename(child.file));
}

/**
 * What a child is: the CLI, another Node process, or neither. Only the CLI is
 * refused; the other two are told apart for the message and the tests.
 *
 * The CLI is named by its file (`cli.js`, `cli.ts`) anywhere in the command,
 * by a path that leads to the built `dist/cli.js` under any name, or by its
 * bin name `hackmyagent`. A bin name and a Node launcher are read as the file
 * the child's own PATH resolves them to, so a stub a test puts on that PATH
 * is what it is, and a name the PATH does not hold counts as the real one.
 */
export function childKind(child: Child): ChildKind {
  const all = [child.file, ...child.args];
  if (all.some((a) => CLI_FILE.test(a))) return 'cli';
  const inShell = shellLine(child);
  const words = new Set<string>(all);
  if (inShell) for (const a of all) for (const w of a.split(SHELL_BREAK)) if (w) words.add(w);
  const viaNpx = [...words].some((w) => /^npx(\.cmd)?$/i.test(path.basename(w)));

  let kind: ChildKind = 'other';
  for (const word of words) {
    if (word.length > 4096 || word.includes('\n')) continue;
    const base = path.basename(word);
    const isBin = BIN_NAME.test(base);
    // Only the command itself, or a word of a line of shell, is looked up as a launcher.
    const isLauncher = NODE_NAME.test(base) && (word === child.file || inShell);
    if (isBin || isLauncher) {
      const file = fileOf(word, child);
      if (file === 'folder') continue; // a checkout's folder is named like the bin
      // A path that leads to no file starts nothing (an address, a name in a text).
      if (file === undefined && /[\\/]/.test(word)) continue;
      // npx fetches a name it does not find; a bare name the PATH does not hold counts as the real one.
      const what = file === undefined || (isBin && viaNpx) ? (isBin ? 'cli' : 'node') : runs(file);
      if (what === 'cli' || (isBin && what === 'node')) return 'cli';
      if (what === 'node') kind = 'node';
      continue;
    }
    if (word === child.file || !inShell) {
      const resolved = path.resolve(child.cwd, word);
      try {
        if (statSync(resolved).isFile()) {
          const real = realpathSync(resolved);
          builtCliReal ??= existsSync(BUILT_CLI) ? realpathSync(BUILT_CLI) : '';
          nodeReal ??= realpathSync(process.execPath);
          if (real === builtCliReal) return 'cli';
          if (word === child.file && real === nodeReal) kind = 'node';
        }
      } catch { /* not a file on disk */ }
    }
  }
  if (child.via === 'fork') return 'node';
  return kind;
}

const ENV_NAMES = ['OPENA2A_TELEMETRY', 'DO_NOT_TRACK', 'NODE_ENV', ...CI_MARKERS, ...TEST_RUNNER_MARKERS];
const NAMES = `(${ENV_NAMES.join('|')})`;
const SETS_ENV_IN_TEXT = new RegExp(
  `(^|[\\s"'\`;&|(])(env\\s+(-i|--ignore-environment)(?=\\s)|env\\s+(-u\\s*|--unset=)${NAMES}(?=$|\\s)|unset\\s+(-v\\s+)?([A-Za-z_0-9]+\\s+)*${NAMES}(?=$|[\\s;&|])|${NAMES}=)`,
);

export interface Refusal {
  testFile: string;
  via: string;
  command: string;
  why: string;
}

/**
 * Why `child` may not start from `testFile` (a path relative to the
 * repository), or undefined when it may.
 */
export function refusalOf(child: Child, testFile: string): string | undefined {
  const kind = childKind(child);
  // Only a child that is the CLI. A Node script or a shell script that is not
  // the CLI is let be, and so is a CLI that such a child starts in its turn:
  // that start happens in another process, which this guard is not in.
  if (kind !== 'cli') return undefined;
  const what = 'the CLI';
  if (kind === 'cli' && shellLine(child) && SETS_ENV_IN_TEXT.test([child.file, ...child.args].join(' '))) {
    return `starts ${what} from a line of shell that sets or removes a telemetry variable or a marker itself, so its environment is not what this guard reads; `
      + 'start it with an argument list and an `env` option instead';
  }
  if (!telemetryOn(child.env)) return undefined;
  const listed = MEASURES_THE_EVENT.some((e) => e.file === testFile);
  const url = child.env.OPENA2A_TELEMETRY_URL ?? '';
  if (listed && keptOnThisMachine(child.env)) return undefined;
  const state = 'its environment carries no CI or test-runner marker, no DO_NOT_TRACK and no OPENA2A_TELEMETRY=off'
    + (child.env.OPENA2A_TELEMETRY ? ` (OPENA2A_TELEMETRY=${child.env.OPENA2A_TELEMETRY})` : '');
  if (listed) {
    return `starts ${what} with usage telemetry on (${state}) and OPENA2A_TELEMETRY_URL=${url || '(unset)'}, which is not a loopback address, and no loopback proxy for every request`;
  }
  return `starts ${what} with usage telemetry on (${state}); add OPENA2A_TELEMETRY: 'off' to the environment it is handed, `
    + 'or, for a file that measures the usage event, list it in MEASURES_THE_EVENT of __tests__/helpers/telemetry-spawn-guard.ts';
}

export class TelemetrySpawnRefused extends Error {
  constructor(readonly refusal: Refusal) {
    super(`${refusal.testFile}: ${refusal.via}(${refusal.command}) ${refusal.why}`);
    this.name = 'TelemetrySpawnRefused';
  }
}

const refusals: Refusal[] = [];

/** The refusals of this test file so far that no `refusedBy` has taken. */
export function outstandingRefusals(): readonly Refusal[] {
  return refusals;
}

/**
 * Run `fn`, which is expected to be refused, and return its refusals, taken
 * off the file's account. For the tests of the guard itself.
 */
export async function refusedBy(fn: () => unknown): Promise<Refusal[]> {
  const before = refusals.length;
  try {
    await fn();
  } catch (err) {
    if (!(err instanceof TelemetrySpawnRefused)) throw err;
  }
  return refusals.splice(before);
}

function currentTestFile(): string {
  const state = (globalThis as { __vitest_worker__?: { filepath?: string } }).__vitest_worker__;
  const file = state?.filepath;
  return file ? path.relative(REPO_ROOT, file).split(path.sep).join('/') : '(no test file)';
}

function copyEnv(env: unknown): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = {};
  const from = (env || process.env) as NodeJS.ProcessEnv;
  // `for in`, as Node builds the child's environment: inherited keys count.
  for (const key in from) {
    const value = from[key];
    if (value !== undefined) out[key] = String(value);
  }
  return out;
}

function optionsOf(rest: readonly unknown[]): Record<string, unknown> {
  for (const r of rest) {
    if (r !== null && typeof r === 'object' && !Array.isArray(r)) return r as Record<string, unknown>;
  }
  return {};
}

function childOf(via: string, callArgs: readonly unknown[]): Child {
  const line = via.startsWith('exec') && !via.startsWith('execFile');
  const file = String(callArgs[0]);
  const args = !line && Array.isArray(callArgs[1]) ? callArgs[1].map(String) : [];
  const options = optionsOf(callArgs.slice(1));
  return {
    via,
    file,
    args,
    env: copyEnv(options.env),
    cwd: typeof options.cwd === 'string' ? options.cwd : options.cwd instanceof URL ? options.cwd.pathname : process.cwd(),
    shell: line || Boolean(options.shell),
  };
}

function check(child: Child): void {
  const testFile = currentTestFile();
  const why = refusalOf(child, testFile);
  if (why === undefined) return;
  const line = [child.file, ...child.args].join(' ');
  const refusal: Refusal = { testFile, via: child.via, command: line.length > 300 ? `${line.slice(0, 297)}...` : line, why };
  refusals.push(refusal);
  throw new TelemetrySpawnRefused(refusal);
}

const INSTALLED = Symbol.for('hackmyagent.telemetry-spawn-guard');
export const ENTRY_POINTS = ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork'] as const;

type AnyFn = (...args: unknown[]) => unknown;

/** Put the guard in front of every way this process starts a child. Once per process. */
export function installTelemetrySpawnGuard(): void {
  const cp = createRequire(__filename)('node:child_process') as Record<string | symbol, unknown>;
  if (cp[INSTALLED]) return;
  cp[INSTALLED] = true;

  for (const name of ENTRY_POINTS) {
    const real = cp[name] as AnyFn & { [promisify.custom]?: AnyFn };
    const guarded = function (this: unknown, ...args: unknown[]): unknown {
      check(childOf(name, args));
      return real.apply(this, args);
    };
    Object.defineProperty(guarded, 'name', { value: name });
    const realPromisified = real[promisify.custom];
    if (realPromisified) {
      // `promisify(exec)` and `promisify(execFile)` return this function, which
      // calls Node's own exec and execFile, not the ones exported here.
      Object.defineProperty(guarded, promisify.custom, {
        enumerable: false,
        value: function (this: unknown, ...args: unknown[]): unknown {
          check(childOf(name, args));
          return realPromisified.apply(this, args);
        },
      });
    }
    cp[name] = guarded;
  }

  // Every asynchronous start ends here, whichever reference to spawn, exec,
  // execFile or fork made it: one a library took before this was installed, or
  // Node's own from inside another entry point.
  const proto = (cp.ChildProcess as { prototype: { spawn: AnyFn } }).prototype;
  const realSpawn = proto.spawn;
  proto.spawn = function (this: unknown, ...args: unknown[]): unknown {
    const o = (args[0] ?? {}) as { file?: unknown; args?: unknown; envPairs?: unknown; cwd?: unknown };
    const env: NodeJS.ProcessEnv = {};
    for (const pair of Array.isArray(o.envPairs) ? o.envPairs : []) {
      const text = String(pair);
      const eq = text.indexOf('=', 1);
      if (eq > 0) env[text.slice(0, eq)] = text.slice(eq + 1);
    }
    const argv = Array.isArray(o.args) ? o.args.map(String) : [];
    check({
      via: 'ChildProcess.spawn',
      file: String(o.file),
      // argv[0] repeats the file.
      args: argv.slice(1),
      env: Array.isArray(o.envPairs) ? env : copyEnv(undefined),
      cwd: typeof o.cwd === 'string' ? o.cwd : process.cwd(),
      shell: false,
    });
    return realSpawn.apply(this, args);
  };

  syncBuiltinESMExports();
}
