/**
 * #447 — what `check` reports today for a finding in a vendored directory.
 *
 * `check <package>` lowers a critical or high finding to low when its file is
 * in a test, build, CI or tooling path. A file in a vendored or third-party
 * directory is in none of those: its finding keeps the severity the rule gave
 * it, is named on the Verdict line, caps the score and sets the exit code,
 * exactly as the same file does under `lib/`.
 *
 * These cells hold that, with no flag, no setting and no ignore file of the
 * person running the check. The directory and the file name are chosen by
 * whoever published the package, so there is one cell for each spelling, and
 * one for each rule whose finding is held. Each cell compares the package with
 * the same files under `lib/`: the findings, the score and the exit code are
 * the same. A change to how `check` grades a vendored path must leave every
 * cell here as it is.
 *
 * Hermetic. For `check <npm package>`, `npm` is a stand-in on PATH that hands
 * back a tarball built here, and the CLI runs with `--no-registry --offline`,
 * with no proxy variables and with __tests__/helpers/loopback-only.cjs
 * preloaded. For `check <url>`, the tarball is served from this process on
 * 127.0.0.1.
 *
 * The fixtures are assembled at run time: the invisible code points are
 * written as escapes and the key block in pieces, so this file carries neither.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as path from 'node:path';
import * as zlib from 'node:zlib';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tarBytes } from '../helpers/archive-fixtures';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFresh);

const LOOPBACK_ONLY = path.join(__dirname, '..', 'helpers', 'loopback-only.cjs');

// `npm pack <name> --pack-destination <dir>`: writes the tarball there and
// prints its file name, as npm does.
const NPM_PACKS = `#!/bin/sh
cp "$HMA_TEST_TARBALL" "$4/example-pkg.tgz" && echo example-pkg.tgz
`;

/** One file whose finding is held, and what `check` reports for it today. */
interface Payload {
  title: string;
  /** Path of the file below the directory under test. */
  file: string;
  body: string;
  checkId: string;
  severity: 'critical' | 'high';
  /** The finding's name, as the Verdict line prints it. */
  name: string;
}

const KEY_BLOCK = [
  '-----BEGIN RSA PRIVATE', ' KEY-----\n',
  'MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\n'.repeat(6),
  '-----END RSA PRIVATE', ' KEY-----\n',
].join('');

const PAYLOADS: Payload[] = [
  {
    title: 'eval() of a request body in JavaScript',
    file: 'a.js',
    body: 'module.exports = (r) => eval(r.body);\n',
    checkId: 'NEMO-009',
    severity: 'critical',
    name: 'Unsafe deserialization: eval()',
  },
  {
    title: 'pickle.load in Python',
    file: 'b.py',
    body: 'import pickle\n\ndef load(fh):\n    return pickle.load(fh)\n',
    checkId: 'NEMO-009',
    severity: 'critical',
    name: 'Unsafe deserialization: pickle.load',
  },
  {
    title: 'exec() of decoded data in Python',
    file: 'c.py',
    body: 'import base64\n\nexec(base64.b64decode("cHJpbnQoMSk="))\n',
    checkId: 'NEMO-009',
    severity: 'critical',
    name: 'eval/exec executes code',
  },
  {
    title: 'yaml.load without SafeLoader in Python',
    file: 'd.py',
    body: 'import yaml\n\ndef load(fh):\n    return yaml.load(fh)\n',
    checkId: 'NEMO-009',
    severity: 'high',
    name: 'Unsafe deserialization: yaml.load without SafeLoader',
  },
  {
    title: 'variation selectors in a JavaScript string',
    file: 'e.js',
    body: `const label = "ok${'\uFE00\uFE01\uFE02\uFE03'.repeat(12)}";\nmodule.exports = label;\n`,
    checkId: 'UNICODE-STEGO-001',
    severity: 'critical',
    name: 'Invisible Unicode Codepoints Detected',
  },
  {
    title: 'zero-width characters in a JavaScript string',
    file: 'f.js',
    body: `const label = "ok${'\u200B\u200C\u200D\u2060'.repeat(12)}";\nmodule.exports = label;\n`,
    checkId: 'UNICODE-STEGO-001',
    severity: 'high',
    name: 'Invisible Unicode Codepoints Detected',
  },
  {
    title: 'a private key file',
    file: 'certs/ca.key',
    body: KEY_BLOCK,
    checkId: 'CRED-002',
    severity: 'critical',
    name: 'Private Key Files',
  },
];

const EVAL = PAYLOADS[0];

/** Directory spellings a publisher gives a vendored or third-party copy. */
const DIRECTORIES = [
  'vendor',
  'Vendor',
  'VENDOR',
  'vendors',
  'vendored',
  '_vendor',
  'lib/vendor',
  'src/pkg/_vendor',
  'static/admin/js/vendor/xregexp',
  'third_party',
  'third-party',
  'thirdparty',
  'ThirdParty',
  '3rdparty',
  'extern',
  'external',
  'deps',
  'bundled',
  'contrib',
  'bower_components/dep',
];

/** File names that say vendor, in a directory that does not. */
const FILE_NAMES = ['vendor.js', 'lib/vendor.js', 'lib/vendor.bundle.js', 'lib/vendor.min.js', 'lib/a.vendor.js', 'lib/vendor-a.js'];

type Files = Record<string, string>;

const under = (dir: string, payloads: Payload[]): Files =>
  Object.fromEntries(payloads.map((p) => [`${dir}/${p.file}`, p.body]));

function tarball(files: Files): Buffer {
  const all: Files = {
    'package.json': JSON.stringify({ name: 'example-pkg', version: '1.0.0', main: 'index.js' }),
    'index.js': 'module.exports = (a, b) => a + b;\n',
    ...files,
  };
  return zlib.gzipSync(tarBytes(
    Object.entries(all).map(([name, body]) => ({ name: `package/${name}`, kind: 'file' as const, data: Buffer.from(body, 'utf-8') })),
  ));
}

function cleanEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  delete env.ANTHROPIC_API_KEY;
  for (const name of ['HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'all_proxy', 'NODE_USE_ENV_PROXY']) {
    delete env[name];
  }
  return env;
}

/** `check example-pkg` on a package holding `files`. */
function checkNpm(files: Files, flags: string[] = []) {
  const dir = tempDir('hma-447-vendored-');
  const bin = path.join(dir, 'bin');
  const home = path.join(dir, 'home');
  const opena2aHome = path.join(dir, 'opena2a');
  for (const d of [bin, home, opena2aHome]) fs.mkdirSync(d);
  fs.writeFileSync(path.join(bin, 'npm'), NPM_PACKS, { mode: 0o755 });
  const tgz = path.join(dir, 'fixture.tgz');
  fs.writeFileSync(tgz, tarball(files));
  const env = cleanEnv();
  const r = spawnSync(process.execPath, [CLI, 'check', 'example-pkg', '--no-registry', '--offline', ...flags], {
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
      NODE_OPTIONS: [env.NODE_OPTIONS, `--require "${LOOPBACK_ONLY}"`].filter(Boolean).join(' '),
      HMA_TEST_TARBALL: tgz,
    },
  });
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

interface Report {
  status: number | null;
  score: number;
  /** Every failed finding: `<checkId> <severity> <file>`, sorted. */
  failed: string[];
  /** Failed findings that record a severity other than the one they carry. */
  regraded: string[];
}

function report(status: number | null, stdout: string, stderr: string): Report {
  let body: any;
  try {
    body = JSON.parse(stdout.slice(stdout.indexOf('{')));
  } catch {
    throw new Error(`no JSON from check (exit ${status}): ${stderr.slice(0, 400)}`);
  }
  const findings = ((body.findings ?? []) as any[]).filter((f) => f.passed === false);
  const row = (f: any) => `${f.checkId} ${f.severity} ${f.file ?? ''}`;
  return {
    status,
    score: body.score,
    failed: findings.map(row).sort(),
    regraded: findings.filter((f) => f.originalSeverity !== undefined).map(row).sort(),
  };
}

function checkNpmJson(files: Files): Report {
  const r = checkNpm(files, ['--json']);
  return report(r.status, r.stdout, r.stderr);
}

/** The rows `payloads` give when they sit under `dir`. */
const rows = (dir: string, payloads: Payload[]) =>
  payloads.map((p) => `${p.checkId} ${p.severity} ${dir}/${p.file}`).sort();

/** The same files under `lib/`, scanned once for each set of payloads. */
const controls = new Map<string, Report>();
function underLib(payloads: Payload[]): Report {
  const id = payloads.map((p) => p.file).join('|');
  let control = controls.get(id);
  if (!control) {
    control = checkNpmJson(under('lib', payloads));
    controls.set(id, control);
  }
  return control;
}

const EXIT_FAIL = 1;

describe('#447 check <npm package>: a finding in vendor/ is graded as the same file under lib/', () => {
  for (const p of PAYLOADS) {
    it(`${p.title}: ${p.checkId} at ${p.severity} in vendor/${p.file}, with the score and exit code of lib/${p.file}`, () => {
      const control = underLib([p]);
      expect(control.failed).toEqual(rows('lib', [p]));
      expect(control.status).toBe(EXIT_FAIL);

      const run = checkNpmJson(under('vendor', [p]));
      expect(run.failed).toEqual(rows('vendor', [p]));
      expect(run.regraded).toEqual([]);
      expect(run.score).toBe(control.score);
      expect(run.status).toBe(EXIT_FAIL);
    }, 240_000);

    it(`${p.title}: the Verdict line names vendor/${p.file}`, () => {
      const run = checkNpm(under('vendor', [p]));
      const verdict = run.stdout.split('\n').find((line) => line.trimStart().startsWith('Verdict')) ?? '';
      expect(verdict, run.stdout.slice(0, 1200)).toContain(`${p.name} in vendor/${p.file}`);
      if (p.severity === 'critical') {
        expect(run.stdout).toContain('1 critical issue found');
        expect(verdict).toContain('Not safe to ship.');
        expect(verdict).toContain('Do not depend on this package as-is.');
      } else {
        expect(run.stdout).toContain('1 high-severity issue found');
        expect(verdict).toContain('Not safe as-is.');
        expect(verdict).toContain('Review before depending on it, or choose a vetted version.');
      }
      expect(run.stdout).toContain(`${p.severity.toUpperCase()}  ${p.name}`);
      expect(run.stdout).not.toContain('LOW here because');
      expect(run.status).toBe(EXIT_FAIL);
    }, 240_000);
  }
});

describe('#447 check <npm package>: each spelling of a vendored directory is graded as lib/', () => {
  for (const dir of DIRECTORIES) {
    it(`${dir}/: every finding at its severity, with the score and exit code of the same files under lib/`, () => {
      const control = underLib(PAYLOADS);
      expect(control.failed).toEqual(rows('lib', PAYLOADS));
      expect(control.status).toBe(EXIT_FAIL);

      const run = checkNpmJson(under(dir, PAYLOADS));
      expect(run.failed).toEqual(rows(dir, PAYLOADS));
      expect(run.regraded).toEqual([]);
      expect(run.score).toBe(control.score);
      expect(run.status).toBe(EXIT_FAIL);
    }, 240_000);
  }
});

describe('#447 check <npm package>: a file name that says vendor is graded as lib/a.js', () => {
  for (const file of FILE_NAMES) {
    it(`${file}: ${EVAL.checkId} at ${EVAL.severity}, with the score and exit code of lib/a.js`, () => {
      const control = underLib([EVAL]);
      expect(control.failed).toEqual(rows('lib', [EVAL]));

      const run = checkNpmJson({ [file]: EVAL.body });
      expect(run.failed).toEqual([`${EVAL.checkId} ${EVAL.severity} ${file}`]);
      expect(run.regraded).toEqual([]);
      expect(run.score).toBe(control.score);
      expect(run.status).toBe(EXIT_FAIL);
    }, 240_000);
  }
});

describe('#447 check <url>: a finding in a vendored directory of a tarball is graded as lib/', () => {
  const URL_DIRECTORIES = ['lib', 'vendor', 'third_party'];
  const served = new Map<string, Buffer>(URL_DIRECTORIES.map((dir) => [`/${dir}.tar.gz`, tarball(under(dir, PAYLOADS))]));

  let server: http.Server | undefined;
  let base = '';

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      const bytes = served.get(req.url ?? '');
      if (!bytes) { res.statusCode = 404; res.end(); return; }
      res.writeHead(200, { 'content-type': 'application/gzip', 'content-length': bytes.length });
      res.end(req.method === 'HEAD' ? undefined : bytes);
    });
    await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', () => resolve()));
    const address = server.address();
    if (address && typeof address === 'object') base = `http://127.0.0.1:${address.port}`;
  });

  afterAll(async () => {
    if (server) await new Promise<void>((resolve) => server!.close(() => resolve()));
  });

  /**
   * Async on purpose: the archive is served from THIS process, and
   * `spawnSync` would block the event loop that answers the child's download.
   */
  function checkUrl(target: string): Promise<Report> {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [CLI, 'check', target, '--no-registry', '--json'], {
        env: {
          ...cleanEnv(),
          NO_COLOR: '1',
          OPENA2A_TELEMETRY: 'off',
          HOME: tempDir('hma-home-'),
        },
      });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (d) => { stdout += d; });
      child.stderr.on('data', (d) => { stderr += d; });
      const killer = setTimeout(() => child.kill('SIGKILL'), 240_000);
      child.on('error', (e) => { clearTimeout(killer); reject(e); });
      child.on('close', (status) => {
        clearTimeout(killer);
        try {
          resolve(report(status, stdout, stderr));
        } catch (e) {
          reject(e);
        }
      });
    });
  }

  let control: Promise<Report> | undefined;

  for (const dir of URL_DIRECTORIES.slice(1)) {
    it(`${dir}/: every finding at its severity, with the score and exit code of the same files under lib/`, async () => {
      control ??= checkUrl(`${base}/lib.tar.gz`);
      const [run, lib] = await Promise.all([checkUrl(`${base}/${dir}.tar.gz`), control]);
      expect(lib.failed).toEqual(rows('lib', PAYLOADS));
      expect(lib.status).toBe(EXIT_FAIL);

      expect(run.failed).toEqual(rows(dir, PAYLOADS));
      expect(run.regraded).toEqual([]);
      expect(run.score).toBe(lib.score);
      expect(run.status).toBe(EXIT_FAIL);
    }, 300_000);
  }
});
