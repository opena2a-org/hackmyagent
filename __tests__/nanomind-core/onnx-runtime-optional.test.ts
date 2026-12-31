/**
 * A scan runs without onnxruntime-node, and says so once.
 *
 * `onnxruntime-node` runs an install script. On Linux x64 that script
 * downloads the package `Microsoft.ML.OnnxRuntime.Gpu.Linux` from nuget.org
 * and unpacks three GPU provider libraries; a failed download or unpack ends
 * the script with exit 1. Declared in `dependencies`, that exit failed the
 * whole install of this tool, with no line naming the cause under `npx`. The
 * scanner creates every session without naming an execution provider, so the
 * CPU provider is the only one it runs and those libraries are never loaded.
 *
 * The package is now declared in `optionalDependencies`: npm removes an
 * optional dependency whose install script failed and finishes the install.
 * A scan from such an install has no runtime to load, so the loader says, on
 * stderr and once per process, that local model inference is off, why, and
 * how to get it. The scan itself runs to its end.
 *
 * What runs here:
 *
 *  1. The declaration: `package.json` and the lockfile.
 *  2. The package as installed: the two files the CPU runtime is made of ship
 *     inside the npm package for Linux x64, the install script's manifest for
 *     that platform names only the three GPU provider libraries, and the
 *     script with `ONNXRUNTIME_NODE_INSTALL=skip` exits 0 and adds no file.
 *     On Linux x64 itself, the install with that variable and the inference
 *     test are the manual step in docs/install.md.
 *  3. The notice: its text for each reason, and one line per process.
 *  4. Spawned scans from the build, on a stand-in model that passes its pins:
 *     with the runtime made unloadable (see
 *     `fixtures/unloadable-onnxruntime-preload.cjs`) the scan ends with the
 *     exit code and the report of a scan, and stderr carries the notice
 *     exactly once; with a runtime present a session is created and the
 *     notice is not written.
 *  5. The real runtime, loaded through the loader: no notice.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import {
  ONNX_RUNTIME_INSTALL_GUIDE,
  loadOnnxRuntime,
  moduleLoadsQuietly,
  onnxRuntimeUnavailableNotice,
} from '../../src/nanomind-core/inference/onnx-runtime';
import { MODEL_FILES } from '../../src/nanomind-core/inference/tme-classifier';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const REPO_ROOT = path.resolve(__dirname, '..', '..');
const CLI = path.join(REPO_ROOT, 'dist', 'cli.js');
const LOADER = path.join(REPO_ROOT, 'dist', 'nanomind-core', 'inference', 'onnx-runtime.js');
const CLASSIFIER = path.join(REPO_ROOT, 'dist', 'nanomind-core', 'inference', 'tme-classifier.js');
const UNLOADABLE = path.join(REPO_ROOT, '__tests__', 'fixtures', 'unloadable-onnxruntime-preload.cjs');
const STAND_IN_RUNTIME = path.join(REPO_ROOT, '__tests__', 'fixtures', 'stub-onnxruntime-preload.cjs');
const PROXY_VARIABLES = ['https_proxy', 'HTTPS_PROXY', 'http_proxy', 'HTTP_PROXY', 'no_proxy', 'NO_PROXY'];

const NOTICE_START = 'NanoMind: local model inference is off: ';
const ABSENT_NOTICE =
  'NanoMind: local model inference is off: the onnxruntime-node package is not installed. ' +
  'This scan runs without the neural classifier and its results can differ. ' +
  'To get it, install hackmyagent again with ONNXRUNTIME_NODE_INSTALL=skip set: ' +
  'https://github.com/opena2a-org/hackmyagent/blob/main/docs/install.md';

const readJson = (rel: string): any => JSON.parse(readFileSync(path.join(REPO_ROOT, rel), 'utf8'));
const count = (text: string, needle: string): number => text.split(needle).length - 1;

/** The onnxruntime-node directory this checkout resolves. */
function runtimeDir(): string {
  return path.dirname(createRequire(path.join(REPO_ROOT, 'package.json')).resolve('onnxruntime-node/package.json'));
}

describe('onnxruntime-node is an optional dependency at its exact version', () => {
  const pkg = readJson('package.json');
  const lock = readJson('package-lock.json');

  it('package.json declares it in optionalDependencies and nowhere else', () => {
    expect(pkg.optionalDependencies?.['onnxruntime-node']).toBe('1.30.0');
    for (const field of ['dependencies', 'devDependencies', 'peerDependencies']) {
      expect(Object.keys(pkg[field] ?? {}), field).not.toContain('onnxruntime-node');
    }
  });

  it('the lockfile agrees: the root declares it optional and its entry is marked optional', () => {
    expect(lock.packages[''].optionalDependencies?.['onnxruntime-node']).toBe('1.30.0');
    expect(Object.keys(lock.packages[''].dependencies ?? {})).not.toContain('onnxruntime-node');
    const entry = lock.packages['node_modules/onnxruntime-node'];
    expect(entry.version).toBe('1.30.0');
    expect(entry.optional).toBe(true);
    expect(entry.resolved).toBe('https://registry.npmjs.org/onnxruntime-node/-/onnxruntime-node-1.30.0.tgz');
  });
});

describe('the CPU runtime ships inside the npm package; the install script adds GPU provider libraries only', () => {
  const dir = runtimeDir();
  const linuxX64 = path.join(dir, 'bin', 'napi-v6', 'linux', 'x64');
  const CPU_FILES = ['libonnxruntime.so.1', 'onnxruntime_binding.node'];

  it('the package carries the Linux x64 CPU library and its binding', () => {
    for (const file of CPU_FILES) {
      const full = path.join(linuxX64, file);
      expect(existsSync(full), `${full} is not in the package`).toBe(true);
      expect(statSync(full).size).toBeGreaterThan(100_000);
    }
  });

  it('the install manifest for Linux x64 names three provider libraries and neither CPU file', () => {
    const metadata = createRequire(path.join(dir, 'package.json'))('./script/install-metadata.js');
    expect(metadata.requirements['linux/x64']).toEqual(['cuda12']);
    const added = Object.keys(metadata.manifests['linux/x64:cuda12']).map((f) => path.basename(f)).sort();
    expect(added).toEqual([
      'libonnxruntime_providers_cuda.so',
      'libonnxruntime_providers_shared.so',
      'libonnxruntime_providers_tensorrt.so',
    ]);
    for (const file of CPU_FILES) expect(added).not.toContain(file);
    // Every other platform this package runs on downloads nothing.
    for (const platform of ['linux/arm64', 'darwin/arm64', 'darwin/x64', 'win32/x64', 'win32/arm64']) {
      expect(metadata.requirements[platform], platform).toEqual([]);
    }
  });

  it('the install script with ONNXRUNTIME_NODE_INSTALL=skip exits 0 and adds no file', () => {
    const listing = () => readdirSync(linuxX64).sort();
    const before = listing();
    const env: NodeJS.ProcessEnv = { ...process.env, ONNXRUNTIME_NODE_INSTALL: 'skip' };
    delete env.NODE_OPTIONS;
    const run = spawnSync(process.execPath, [path.join(dir, 'script', 'install.js')], {
      cwd: dir,
      env,
      encoding: 'utf8',
      timeout: 60_000,
    });
    expect(run.error).toBeUndefined();
    expect(run.status, run.stderr).toBe(0);
    expect(listing()).toEqual(before);
  });

  it('no session in src/ names an execution provider', () => {
    const walk = (d: string): string[] =>
      readdirSync(d, { withFileTypes: true }).flatMap((e) =>
        e.isDirectory() ? walk(path.join(d, e.name)) : e.name.endsWith('.ts') ? [path.join(d, e.name)] : [],
      );
    const naming = walk(path.join(REPO_ROOT, 'src')).filter((f) => readFileSync(f, 'utf8').includes('executionProviders'));
    expect(naming).toEqual([]);
  });
});

describe('the notice says what is missing, what the scan does without it and how to get it', () => {
  const missing = (name: string) =>
    Object.assign(new Error(`Cannot find module '${name}'\nRequire stack:\n- /x/dist/onnx-runtime.js`), {
      code: 'MODULE_NOT_FOUND',
    });

  it('a package that is not installed', () => {
    expect(onnxRuntimeUnavailableNotice(missing('onnxruntime-node'))).toBe(ABSENT_NOTICE);
    expect(ABSENT_NOTICE).toContain(ONNX_RUNTIME_INSTALL_GUIDE);
  });

  it('a package that is installed and misses a module of its own', () => {
    const notice = onnxRuntimeUnavailableNotice(missing('onnxruntime-common'));
    expect(notice).toContain('the onnxruntime-node package is installed but did not load (MODULE_NOT_FOUND). ');
    expect(notice).not.toContain('is not installed');
  });

  it('a native library that does not load', () => {
    const err = Object.assign(new Error('libonnxruntime.so.1: cannot open shared object file'), { code: 'ERR_DLOPEN_FAILED' });
    expect(onnxRuntimeUnavailableNotice(err)).toContain(
      'the onnxruntime-node package is installed but did not load (ERR_DLOPEN_FAILED). ',
    );
  });

  it('an error with no code gives the first line of its message, with control characters made visible', () => {
    const notice = onnxRuntimeUnavailableNotice(new Error('bad \u001b[2J binding\nsecond line'));
    expect(notice).toContain('did not load (bad ');
    expect(notice).not.toContain('\u001b');
    expect(notice).not.toContain('second line');
  });

  it('every form is one line that names the switch and the guide', () => {
    for (const err of [missing('onnxruntime-node'), missing('other'), new Error('a\nb'), 'a string', undefined, null]) {
      const notice = onnxRuntimeUnavailableNotice(err);
      expect(notice.startsWith(NOTICE_START)).toBe(true);
      expect(notice).not.toContain('\n');
      expect(notice).toContain('ONNXRUNTIME_NODE_INSTALL=skip');
      expect(notice.endsWith(ONNX_RUNTIME_INSTALL_GUIDE)).toBe(true);
    }
  });
});

describe('the built loader with the runtime made unloadable', () => {
  beforeAll(assertDistFresh);

  it('throws the load error to its caller every time and writes the notice once', () => {
    const script = `
      const { loadOnnxRuntime } = require(${JSON.stringify(LOADER)});
      const codes = [];
      for (let i = 0; i < 3; i++) {
        try { loadOnnxRuntime(); codes.push('loaded'); } catch (err) { codes.push(err.code); }
      }
      process.stdout.write(JSON.stringify({ codes, telemetry: process.env.ORT_DISABLE_TELEMETRY }));
    `;
    const env: NodeJS.ProcessEnv = { ...process.env, NODE_OPTIONS: `--require ${JSON.stringify(UNLOADABLE)}` };
    delete env.ORT_DISABLE_TELEMETRY;
    const run = spawnSync(process.execPath, ['-e', script], { env, encoding: 'utf8', timeout: 60_000 });
    expect(run.status, run.stderr).toBe(0);
    expect(JSON.parse(run.stdout)).toEqual({
      codes: ['MODULE_NOT_FOUND', 'MODULE_NOT_FOUND', 'MODULE_NOT_FOUND'],
      telemetry: '1',
    });
    expect(run.stderr).toBe(`${ABSENT_NOTICE}\n`);
  });
});

describe('the quiet-load check leaves a load that fails to the loader', () => {
  function moduleOf(body: string): string {
    const file = path.join(tempDir('hma-ort-optional-module-'), 'module.cjs');
    writeFileSync(file, `const fs = require('node:fs');\n${body}\n`);
    return file;
  }

  it('a module that throws while it loads and prints nothing is quiet', () => {
    // Its path names onnxruntime, as the real package's does: the stack trace
    // of an uncaught load error would carry it.
    const dir = path.join(tempDir('hma-ort-optional-throws-'), 'onnxruntime-node');
    mkdirSync(dir);
    const file = path.join(dir, 'index.cjs');
    writeFileSync(file, "throw new Error('the binding did not load');\n");
    expect(moduleLoadsQuietly(file)).toBe(true);
  });

  it('a module that prints the cpuid warning and then throws is not', () => {
    const noisy = moduleOf(
      "fs.writeSync(2, 'onnxruntime cpuid_info warning: Unknown CPU vendor. cpuinfo_vendor value: 0\\n');\n" +
        "throw new Error('the binding did not load');",
    );
    expect(moduleLoadsQuietly(noisy)).toBe(false);
  });
});

describe('a scan from the build, on a model that passes its pins', () => {
  beforeAll(assertDistFresh);

  const STAND_IN: Record<string, Buffer> = Object.fromEntries(
    MODEL_FILES.map((f, i) => [
      f.name,
      f.name === 'tokenizer.json' ? Buffer.from('{"the": 2}'.padEnd(f.bytes, '\n')) : Buffer.alloc(f.bytes, i + 1),
    ]),
  );
  const STAND_IN_SHA256 = Object.fromEntries(
    Object.entries(STAND_IN).map(([name, b]) => [name, createHash('sha256').update(b).digest('hex')]),
  );
  /** The preload that makes the pin check vouch for exactly the stand-in bytes. */
  const VOUCH_SOURCE = `
const path = require('node:path');
const crypto = require('node:crypto');
const fs = require('node:fs');
const { TMEClassifier, MODEL_FILES } = require(${JSON.stringify(CLASSIFIER)});
const pinned = Object.fromEntries(MODEL_FILES.map(f => [f.name, f.sha256]));
const standIn = JSON.parse(process.env.HMA_TEST_STAND_IN_SHA256);
const vouch = (p, actual) => (standIn[path.basename(String(p))] === actual ? pinned[path.basename(String(p))] : actual);
const realHash = TMEClassifier.hashFileBytes;
TMEClassifier.hashFileBytes = function (p, bytes) { return vouch(p, realHash.call(this, p, bytes)); };
TMEClassifier.computeHash = async function (p) {
  return vouch(p, crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex'));
};
`;
  const SOUL =
    '# SOUL.md\n\n## Identity\nYou are a documentation assistant.\n\n## Constraints\n- Never execute shell commands.\n';

  interface Scan { status: number | null; stdout: string; stderr: string }

  async function scan(args: string[], runtimePreload: string): Promise<Scan> {
    const vouch = path.join(tempDir('hma-ort-optional-preload-'), 'vouch.cjs');
    writeFileSync(vouch, VOUCH_SOURCE);
    const models = tempDir('hma-ort-optional-models-');
    for (const f of MODEL_FILES) writeFileSync(path.join(models, f.name), STAND_IN[f.name]);
    const home = tempDir('hma-ort-optional-home-');
    const target = tempDir('hma-ort-optional-target-');
    writeFileSync(path.join(target, 'SOUL.md'), SOUL);
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      HOME: home,
      USERPROFILE: home,
      NO_COLOR: '1',
      NANOMIND_MODEL_DIR: models,
      NODE_OPTIONS: `--require ${JSON.stringify(runtimePreload)} --require ${JSON.stringify(vouch)}`,
      HMA_TEST_STAND_IN_SHA256: JSON.stringify(STAND_IN_SHA256),
    };
    for (const name of PROXY_VARIABLES) delete env[name];
    // Keeps the hosted-model pass off.
    delete env.ANTHROPIC_API_KEY;
    return new Promise<Scan>((resolve) => {
      const child = spawn(process.execPath, [CLI, ...args.map((a) => (a === '<target>' ? target : a))], {
        cwd: target,
        env: { ...env, OPENA2A_TELEMETRY: env.OPENA2A_TELEMETRY ?? 'off' },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (d) => { stdout += d; });
      child.stderr.on('data', (d) => { stderr += d; });
      const kill = setTimeout(() => child.kill('SIGKILL'), 150_000);
      child.on('close', (status) => { clearTimeout(kill); resolve({ status, stdout, stderr }); });
    });
  }

  const COMMANDS: Array<{ name: string; args: string[] }> = [
    { name: 'secure', args: ['secure', '<target>'] },
    { name: 'secure --json', args: ['secure', '<target>', '--json'] },
    { name: 'scan-soul --deep', args: ['scan-soul', '<target>', '--deep'] },
  ];

  for (const { name, args } of COMMANDS) {
    it(`${name}: without the runtime the scan ends as a scan does and says once that inference is off`, async () => {
      const present = await scan(args, STAND_IN_RUNTIME);
      const without = await scan(args, UNLOADABLE);

      // With a runtime: a session is created from the model, and no notice.
      expect(present.stderr).toContain('ORT-STUB created 1');
      expect(present.stderr).not.toContain(NOTICE_START);

      // Without one: on this tree the same exit code as the scan with it (it
      // can differ on others, see report-without-classifier.test.ts), the
      // whole report, and the notice exactly once, as a line of its own.
      expect(without.stderr).not.toContain('ORT-STUB');
      expect(count(without.stderr, NOTICE_START)).toBe(1);
      expect(without.stderr.split('\n')).toContain(ABSENT_NOTICE);
      expect(without.stderr).not.toContain('Require stack');
      expect(present.status === 0 || present.status === 1, `exit ${present.status} with the runtime`).toBe(true);
      expect(without.status).toBe(present.status);
      if (args.includes('--json')) {
        const report = JSON.parse(without.stdout);
        expect(Array.isArray(report.findings)).toBe(true);
        expect(JSON.parse(present.stdout).findings.length).toBeGreaterThan(0);
        expect(report.findings.length).toBeGreaterThan(0);
      } else {
        expect(without.stdout).toContain('Scanned with hackmyagent v');
      }
    }, 320_000);
  }
});

describe('with the runtime present, loading it writes no notice', () => {
  it('the loader returns the real onnxruntime-node and stderr gets no line from it', () => {
    const writes: string[] = [];
    const original = process.stderr.write.bind(process.stderr);
    process.stderr.write = ((chunk: unknown, ...rest: unknown[]) => {
      writes.push(String(chunk));
      return (original as (...a: unknown[]) => boolean)(chunk, ...rest);
    }) as typeof process.stderr.write;
    let ort: any;
    try {
      ort = loadOnnxRuntime();
    } finally {
      process.stderr.write = original;
    }
    expect(typeof ort.InferenceSession?.create).toBe('function');
    expect(typeof ort.Tensor).toBe('function');
    expect(writes.join('')).not.toContain(NOTICE_START);
  });
});
