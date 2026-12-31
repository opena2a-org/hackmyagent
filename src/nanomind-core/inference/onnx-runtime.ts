import { spawnSync } from 'node:child_process';
import { escapeForDisplay } from '../../ui/display-safe';

/**
 * The one place this package loads onnxruntime-node, with the runtime's own
 * telemetry turned off.
 *
 * Official onnxruntime builds from 1.29.0 on carry a telemetry client that is
 * on by default on macOS and Linux. On the first session a process creates it
 * writes a persistent device identifier and an event queue under the home
 * directory (`~/Library/Application Support/Microsoft/DeveloperTools/.onnxruntime`
 * on macOS). Upstream documents `ORT_DISABLE_TELEMETRY=1`, set before the
 * runtime initialises, as preventing the uploader, the events and the
 * identifier. The runtime reads it from the process environment when the
 * first session sets up its environment, and assigning `process.env` on the
 * main thread sets that environment, so the assignment is made here, before
 * the package is required at all. Measured with 1.30.0 on macOS arm64 under
 * an empty HOME: a session created after this assignment writes nothing
 * there, one created without it writes `deviceid` and `onnxruntime.db`.
 *
 * The value is set for the whole process, whatever the caller's environment
 * holds, so no scan starts the client.
 *
 * In a worker thread `process.env` is a copy that native code does not see,
 * so there this assignment does not reach the runtime. The CLI loads it on
 * the main thread.
 */
export function loadOnnxRuntime(): any {
  process.env.ORT_DISABLE_TELEMETRY = '1';
  try {
    return require('onnxruntime-node');
  } catch (err) {
    sayOnnxRuntimeUnavailable(err);
    throw err;
  }
}

/** The runtime package, as `package.json` names it. */
const ONNX_RUNTIME_PACKAGE = 'onnxruntime-node';

/** Where the steps to get the runtime back are written. */
export const ONNX_RUNTIME_INSTALL_GUIDE = 'https://github.com/opena2a-org/hackmyagent/blob/main/docs/install.md';

/**
 * The line a scan prints when the runtime cannot be loaded: what is missing,
 * what the scan does without it and how to get it.
 *
 * `onnxruntime-node` is an optional dependency, so that a failure of its
 * install script does not fail the install of this tool: on Linux x64 that
 * script downloads GPU provider libraries this tool never asks for (no
 * session here names an execution provider, so the CPU provider is the only
 * one that runs), and npm fails the whole install of a required dependency
 * whose script exits 1. npm removes an optional dependency whose script
 * failed, and `--omit=optional` leaves it out, so the package can be absent.
 * It can also be present with a native library that does not load. The two
 * are told apart here, because the remedy is read from the reason.
 *
 * The reason is the error's code, or the first line of its message. Both come
 * from Node and name this installation, never the scanned tree; they are
 * escaped for display all the same.
 */
export function onnxRuntimeUnavailableNotice(err: unknown): string {
  const e = (err ?? {}) as { code?: unknown; message?: unknown };
  const message = typeof e.message === 'string' ? e.message : String(err);
  const absent = e.code === 'MODULE_NOT_FOUND' && message.includes(`'${ONNX_RUNTIME_PACKAGE}'`);
  const detail = typeof e.code === 'string' && e.code !== '' ? e.code : (message.split('\n')[0] ?? '').slice(0, 160);
  const why = absent
    ? `the ${ONNX_RUNTIME_PACKAGE} package is not installed`
    : `the ${ONNX_RUNTIME_PACKAGE} package is installed but did not load (${escapeForDisplay(detail)})`;
  return (
    `NanoMind: local model inference is off: ${why}. ` +
    'This scan runs without the neural classifier and its results can differ. ' +
    `To get it, install hackmyagent again with ONNXRUNTIME_NODE_INSTALL=skip set: ${ONNX_RUNTIME_INSTALL_GUIDE}`
  );
}

let unavailableSaid = false;

/**
 * Writes the notice to stderr, once per process and in every output mode: a
 * `--json` or `--ci` run is the run where a classifier that silently did not
 * start goes unnoticed. Every later failed load in the same process is the
 * same fact and adds no line.
 */
function sayOnnxRuntimeUnavailable(err: unknown): void {
  if (unavailableSaid) return;
  unavailableSaid = true;
  process.stderr.write(`${onnxRuntimeUnavailableNotice(err)}\n`);
}

/**
 * Whether requiring onnxruntime-node in this process writes nothing to
 * stdout or stderr.
 *
 * On Linux arm64 under Apple silicon virtualization, loading the library
 * prints
 *
 *   onnxruntime cpuid_info warning: Unknown CPU vendor. cpuinfo_vendor value: 0
 *
 * to stderr. It is written while the shared library is being loaded: a static
 * initializer in `libonnxruntime.so.1` builds the runtime's CPU description
 * during `dlopen`, before any onnxruntime logger exists, and with no logger
 * onnxruntime writes the warning to `std::cerr` itself. `env.logLevel` and the
 * session's `logSeverityLevel` are both applied later, so neither can silence
 * it, and nothing in Node can redirect a native write to file descriptor 2.
 * Once the library is loaded into a scan the line is already in the report.
 *
 * So, on Linux, the library is first loaded in a child Node process whose
 * output is captured and discarded. If that load wrote anything naming
 * onnxruntime, the scan does not load the library and keeps vocabulary
 * scoring, the same result as any other failure to start neural inference.
 * The child runs without NODE_OPTIONS, so a preload set for the scan does not
 * print into the captured output.
 *
 * macOS does not detect the CPU this way and is not probed. If the probe
 * cannot run at all, the answer is yes and the library loads as it did
 * before. The answer is kept for the life of the process.
 */
let quietLoad: boolean | undefined;

export function onnxRuntimeLoadsQuietly(): boolean {
  if (quietLoad !== undefined) return quietLoad;
  if (process.platform !== 'linux') {
    quietLoad = true;
    return quietLoad;
  }
  let resolved: string;
  try {
    resolved = require.resolve('onnxruntime-node');
  } catch {
    // Not installed: the require that follows fails on its own, and its
    // caller already handles that.
    quietLoad = true;
    return quietLoad;
  }
  quietLoad = moduleLoadsQuietly(resolved);
  return quietLoad;
}

/**
 * Requires `modulePath` in a child Node process and reports whether that
 * wrote nothing naming onnxruntime to stdout or stderr. Exported for its test.
 */
export function moduleLoadsQuietly(modulePath: string): boolean {
  const env: NodeJS.ProcessEnv = { ...process.env, ORT_DISABLE_TELEMETRY: '1' };
  delete env.NODE_OPTIONS;
  // A load that throws is caught in the child, so Node prints no stack trace
  // there: a trace names the module's path, which reads as output naming
  // onnxruntime. What is left is what the library itself wrote. A module that
  // cannot be loaded and wrote nothing is quiet, so the caller goes on to load
  // it, that load fails in this process, and `loadOnnxRuntime` says why.
  const run = spawnSync(process.execPath, ['-e', `try { require(${JSON.stringify(modulePath)}) } catch { process.exitCode = 1 }`], {
    env,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 30_000,
    windowsHide: true,
  });
  if (run.error) return true;
  return !/onnxruntime/i.test(`${run.stdout ?? ''}${run.stderr ?? ''}`);
}
