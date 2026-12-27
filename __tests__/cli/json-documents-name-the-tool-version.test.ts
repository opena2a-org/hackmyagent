/**
 * Three JSON documents of a scan name the version of the tool that wrote
 * them, and the benchmark document carries each control's framework mappings.
 *
 *   - `secure --json --output <file>`: the stdout document named the version
 *     and the file did not. The file now opens with `hackmyagentVersion` too.
 *   - `secure -b oasb-1 --format json` and `attack --format json`: both
 *     already opened with `hackmyagentVersion`, on stdout and in a file. The
 *     cases here hold that key in place. What is new is the newline that ends
 *     the `--output` file, as it ends the stdout form.
 *
 * All three are built by the builder the shared stdout writer uses.
 *
 * The OASB-1 catalogue holds `frameworkMappings` on every control and no
 * output carried them. A control result now carries its control's mappings,
 * as its last key, when the catalogue has them.
 *
 * Every spawn case runs the built CLI over a tree made here, with a HOME of
 * its own and no network: `--static-only` for the scans, `--local` for the
 * attack (payloads are generated and no agent is contacted).
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { reportedVersion } from '../../src/version';
import { generateBenchmarkReport } from '../../src/benchmarks/benchmark-report';
import { OASB_1_CATEGORIES } from '../../src/benchmarks/oasb-1';

const REPO_ROOT = path.join(__dirname, '..', '..');
const CLI = path.join(REPO_ROOT, 'dist', 'cli.js');
const PACKAGE_VERSION = (JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')) as { version: string }).version;
/**
 * The version this build reports: package.json's own for a build of the
 * release tag, and the same with the commit after it for a build of any other
 * commit (src/version.ts). `--version` prints this string.
 */
const VERSION = reportedVersion(PACKAGE_VERSION, path.join(REPO_ROOT, 'dist'));

const STATIC = ['--static-only', '--no-machine-posture'];

type Doc = Record<string, unknown>;
type ControlDoc = Record<string, unknown> & { controlId: string };
type FrameworkMappings = Record<string, string[]>;

beforeAll(assertDistFresh);

function run(args: string[]) {
  const res = spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf-8',
    timeout: 240_000,
    env: {
      ...process.env,
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      HOME: tempDir('hma-home-'),
    },
  });
  return { status: res.status, out: res.stdout ?? '', err: res.stderr ?? '' };
}

/** A tree with one failing MCP record on a line and one failing record with no line. */
function scanTree(): string {
  const dir = tempDir('hma-version-doc-');
  const server = { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] };
  fs.writeFileSync(path.join(dir, '.mcp.json'), JSON.stringify({ mcpServers: { fs: server } }) + '\n');
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'fx', version: '1.0.0', dependencies: { 'left-pad': '1.3.0' } }) + '\n');
  return dir;
}

/** Run a command twice: once to stdout, once with `--output <file>`. Returns the bytes of each. */
function bothForms(args: string[]): { stdout: string; file: string; stderr: string } {
  const toStdout = run(args);
  const file = path.join(tempDir('hma-version-out-'), 'report.json');
  const toFile = run([...args, '--output', file]);
  expect(fs.existsSync(file), `no file written: ${toFile.err}`).toBe(true);
  return { stdout: toStdout.out, file: fs.readFileSync(file, 'utf8'), stderr: `${toStdout.err}\n${toFile.err}` };
}

/**
 * The document names this build's version, as its first key, in the bytes the
 * shared builder writes: a two-space indent and one closing newline.
 */
function expectVersionedDocument(bytes: string, label: string): Doc {
  expect(bytes.startsWith(`{\n  "hackmyagentVersion": ${JSON.stringify(VERSION)},\n`), `${label}: opens with\n${bytes.slice(0, 120)}`).toBe(true);
  expect(bytes.endsWith('}\n'), `${label}: ends with ${JSON.stringify(bytes.slice(-12))}`).toBe(true);
  expect(bytes.endsWith('\n\n'), `${label}: ends with a second newline`).toBe(false);
  const doc = JSON.parse(bytes) as Doc;
  expect(Object.keys(doc)[0], label).toBe('hackmyagentVersion');
  expect(doc.hackmyagentVersion, label).toBe(VERSION);
  return doc;
}

/** Each control of the catalogue, by id. */
const CATALOGUE = new Map(OASB_1_CATEGORIES.flatMap((cat) => cat.controls).map((c) => [c.id, c] as const));

function controlsOf(doc: Doc): ControlDoc[] {
  return (doc.categories as Array<{ controls: ControlDoc[] }>).flatMap((cat) => cat.controls);
}

describe('the version these cases compare against', () => {
  it('is package.json\'s version, with nothing after it but the commit of an unreleased build', () => {
    expect(PACKAGE_VERSION).toMatch(/^\d+\.\d+\.\d+/);
    expect(VERSION.startsWith(PACKAGE_VERSION)).toBe(true);
    expect(VERSION.slice(PACKAGE_VERSION.length)).toMatch(/^(\+dev(\.[0-9a-f]{8})?)?$/);
  });

  it('is what the built CLI prints for --version', () => {
    const res = run(['--version']);
    expect(res.out.trim(), res.err).toBe(`hackmyagent ${VERSION}`);
  });
});

describe('three JSON documents name the tool version, in a file as on stdout', { timeout: 300_000 }, () => {
  it('secure --json: the --output file opens with hackmyagentVersion, with the keys of the stdout document in the same order', () => {
    const { stdout, file, stderr } = bothForms(['secure', scanTree(), ...STATIC, '--json']);
    const fromStdout = expectVersionedDocument(stdout, `secure --json on stdout\n${stderr}`);
    const fromFile = expectVersionedDocument(file, `secure --json --output\n${stderr}`);
    expect(Object.keys(fromFile)).toEqual(Object.keys(fromStdout));
    // The scan itself is in the document: this is not an error object.
    expect(Array.isArray(fromFile.findings)).toBe(true);
    expect(typeof fromFile.score).toBe('number');
  });

  it('secure -b oasb-1 --format json: stdout and the --output file both open with hackmyagentVersion', () => {
    const { stdout, file, stderr } = bothForms(['secure', scanTree(), '-b', 'oasb-1', ...STATIC, '--format', 'json']);
    const fromStdout = expectVersionedDocument(stdout, `benchmark json on stdout\n${stderr}`);
    const fromFile = expectVersionedDocument(file, `benchmark json --output\n${stderr}`);
    expect(Object.keys(fromFile)).toEqual(Object.keys(fromStdout));
    // The benchmark's own `version` key is the benchmark's, and is still there.
    expect(fromFile.benchmark).toMatch(/^OASB-1/);
    expect(fromFile.version).toBe(fromStdout.version);
    expect(fromFile.version).not.toBe(VERSION);
    // The two runs read the same tree: the same document but for its clock.
    expect({ ...fromFile, timestamp: null }).toEqual({ ...fromStdout, timestamp: null });
  });

  it('attack --format json: stdout and the --output file both open with hackmyagentVersion', () => {
    const args = ['attack', '--local', '--category', 'prompt-injection', '--format', 'json'];
    const { stdout, file, stderr } = bothForms(args);
    const fromStdout = expectVersionedDocument(stdout, `attack json on stdout\n${stderr}`);
    const fromFile = expectVersionedDocument(file, `attack json --output\n${stderr}`);
    expect(Object.keys(fromFile)).toEqual(Object.keys(fromStdout));
    // The keys the document had, in the order it had them, after the version.
    expect(Object.keys(fromFile)).toEqual([
      'hackmyagentVersion', 'target', 'targetType', 'intensity', 'categories', 'startTime', 'endTime',
      'duration', 'summary', 'results', 'verdict', 'riskScore', 'riskRating', 'coverage',
    ]);
    expect(fromFile.targetType).toBe('local');
  });
});

describe('the benchmark JSON carries each control\'s framework mappings', { timeout: 300_000 }, () => {
  it('the catalogue has mappings on every control, so every case below reads a mapped control', () => {
    expect(CATALOGUE.size).toBeGreaterThan(0);
    const unmapped = [...CATALOGUE.values()].filter((c) => !c.frameworkMappings || Object.keys(c.frameworkMappings).length === 0);
    expect(unmapped.map((c) => c.id)).toEqual([]);
  });

  it('secure -b oasb-1 -l L3 --format json: every control of the catalogue is there with the catalogue\'s mappings', () => {
    const res = run(['secure', scanTree(), '-b', 'oasb-1', '-l', 'L3', ...STATIC, '--format', 'json']);
    const controls = controlsOf(expectVersionedDocument(res.out, `benchmark json -l L3\n${res.err}`));
    expect(controls.map((c) => c.controlId).sort()).toEqual([...CATALOGUE.keys()].sort());
    const lacking = controls.filter((c) => CATALOGUE.get(c.controlId)?.frameworkMappings && c.frameworkMappings === undefined);
    expect(lacking.map((c) => c.controlId), 'controls with mappings in the catalogue and none in the document').toEqual([]);
    for (const c of controls) {
      expect(c.frameworkMappings, `control ${c.controlId}`).toEqual(CATALOGUE.get(c.controlId)?.frameworkMappings);
    }
    // Every status carries them, not only a failed control.
    const statuses = new Set(controls.map((c) => c.status));
    expect(statuses.has('failed'), [...statuses].join(', ')).toBe(true);
    expect(statuses.size, [...statuses].join(', ')).toBeGreaterThan(1);
  });

  it('the mappings are the last key of a control, after the keys it had, in the order they had', () => {
    const res = run(['secure', scanTree(), '-b', 'oasb-1', ...STATIC, '--format', 'json']);
    const controls = controlsOf(JSON.parse(res.out) as Doc);
    const c21 = controls.find((c) => c.controlId === '2.1');
    expect(c21, res.err).toBeDefined();
    expect(Object.keys(c21 as ControlDoc)).toEqual([
      'controlId', 'name', 'level', 'status', 'findings', 'failingRecords', 'remediation', 'frameworkMappings',
    ]);
    for (const c of controls) {
      expect(Object.keys(c).at(-1), `control ${c.controlId}`).toBe('frameworkMappings');
    }
  });

  it('the report builder gives each control result a copy: changing a result leaves the catalogue as it was', () => {
    const before = JSON.stringify(OASB_1_CATEGORIES);
    const report = generateBenchmarkReport([], 'L3');
    const results = report.categories.flatMap((cat) => cat.controls);
    expect(results).toHaveLength(CATALOGUE.size);
    for (const r of results) {
      const inCatalogue = CATALOGUE.get(r.controlId)?.frameworkMappings as FrameworkMappings | undefined;
      expect(r.frameworkMappings, `control ${r.controlId}`).toEqual(inCatalogue);
      expect(r.frameworkMappings, `control ${r.controlId}`).not.toBe(inCatalogue);
      for (const list of Object.values((r.frameworkMappings ?? {}) as FrameworkMappings)) list.push('changed by the caller');
    }
    expect(JSON.stringify(OASB_1_CATEGORIES)).toBe(before);
    // A later report reads the catalogue, not the changed result.
    const again = generateBenchmarkReport([], 'L3').categories.flatMap((cat) => cat.controls);
    for (const r of again) {
      expect(r.frameworkMappings, `control ${r.controlId}`).toEqual(CATALOGUE.get(r.controlId)?.frameworkMappings);
    }
  });
});
