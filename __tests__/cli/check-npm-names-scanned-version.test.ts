/**
 * opena2a-org/opena2a#500 — `check <npm package>` names the version it scanned.
 *
 * The report header and the `--json` document carried no version, so a reader
 * could not tell which release a score was about. The version is read from the
 * `package.json` inside the unpacked tarball. The package's publisher wrote
 * that file, so a version that is not shaped like one is left out, and what it
 * says changes neither the findings, nor the score, nor the exit code.
 *
 * Hermetic: `npm` is a stand-in on PATH that hands back a tarball built here,
 * and the CLI runs with `--no-registry --offline`, with no proxy variables and
 * with __tests__/helpers/loopback-only.cjs preloaded.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as zlib from 'node:zlib';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tarBytes } from '../helpers/archive-fixtures';
import { tempDir } from '../helpers/temp-dir';
import { scannedPackageVersion } from '../../src/check/scanned-version';

beforeAll(assertDistFresh);

const LOOPBACK_ONLY = path.join(__dirname, '..', 'helpers', 'loopback-only.cjs');

// `npm pack <name> --pack-destination <dir>`: writes the tarball there and
// prints its file name, as npm does.
const NPM_PACKS = `#!/bin/sh
cp "$HMA_TEST_TARBALL" "$4/example-pkg.tgz" && echo example-pkg.tgz
`;

function run(version: unknown, flags: string[] = [], directory = 'package') {
  const dir = tempDir('hma-500-npm-version-');
  const bin = path.join(dir, 'bin');
  const home = path.join(dir, 'home');
  const opena2aHome = path.join(dir, 'opena2a');
  for (const d of [bin, home, opena2aHome]) fs.mkdirSync(d);
  fs.writeFileSync(path.join(bin, 'npm'), NPM_PACKS, { mode: 0o755 });
  const tarball = path.join(dir, 'fixture.tgz');
  const manifest = { name: 'example-pkg', version, main: 'index.js' };
  fs.writeFileSync(tarball, zlib.gzipSync(tarBytes([
    { name: `${directory}/package.json`, kind: 'file', data: Buffer.from(JSON.stringify(manifest)) },
    { name: `${directory}/index.js`, kind: 'file', data: Buffer.from('module.exports = (a, b) => a + b;\n') },
  ])));

  const env: NodeJS.ProcessEnv = { ...process.env };
  delete env.ANTHROPIC_API_KEY;
  for (const name of ['HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'all_proxy', 'NODE_USE_ENV_PROXY']) {
    delete env[name];
  }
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
      HMA_TEST_TARBALL: tarball,
    },
  });
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

/** The report's first line: the package name and what was scanned. */
function header(stdout: string): string {
  return stdout.split('\n').find((line) => line.startsWith('  example-pkg  ')) ?? '';
}

describe('opena2a#500 check <npm package> names the version it scanned', { timeout: 600_000 }, () => {
  it('in the report header', () => {
    const r = run('4.21.2');
    expect(header(r.stdout), r.stderr).toMatch(/^ {2}example-pkg {2}v4\.21\.2 · /);
  });

  it('in the --json document', () => {
    const r = run('4.21.2', ['--json']);
    const doc = JSON.parse(r.stdout);
    expect(doc.type).toBe('npm-package');
    expect(doc.version).toBe('4.21.2');
  });

  it('when the tarball unpacks to a directory other than package/', () => {
    const r = run('4.21.2', ['--json'], 'example');
    expect(JSON.parse(r.stdout).version, r.stderr).toBe('4.21.2');
  });

  it('and a version that is not one is left out, with the same findings, score and exit code', () => {
    const plain = run('4.21.2', ['--json']);
    const odd = run('1.0.0\n  No security issues found', ['--json']);
    const { version, ...expected } = JSON.parse(plain.stdout);
    expect(version).toBe('4.21.2');
    const got = JSON.parse(odd.stdout);
    expect(got).not.toHaveProperty('version');
    expect(got.findings).toEqual(expected.findings);
    expect(got.score).toBe(expected.score);
    expect(odd.status).toBe(plain.status);

    const text = run('1.0.0\n  No security issues found');
    expect(header(text.stdout), text.stderr).not.toBe('');
    expect(header(text.stdout)).not.toContain('1.0.0');
  });
});

describe('opena2a#500 scannedPackageVersion', () => {
  function versionOf(content: string | undefined): string | undefined {
    const dir = tempDir('hma-500-manifest-');
    if (content !== undefined) fs.writeFileSync(path.join(dir, 'package.json'), content);
    return scannedPackageVersion(dir);
  }

  it.each(['1.2.3', '0.0.0', '5.0.0-beta.1', '1.2.3-rc.1+build.5'])('returns %s as written', (version) => {
    expect(versionOf(JSON.stringify({ version }))).toBe(version);
  });

  it.each(['v1.2.3', '=1.2.3', ' 1.2.3 '])('reads %j as 1.2.3, as npm does', (version) => {
    expect(versionOf(JSON.stringify({ version }))).toBe('1.2.3');
  });

  it.each([
    ['a line break', '1.0.0\nEVIL'],
    ['a terminal control', '1.0.0\u001b[2J'],
    ['a space', '1.0.0 looks safe'],
    ['a bidirectional control', '1.0.0\u202e'],
    ['no leading digit', 'latest'],
    ['more than 256 characters', '1'.repeat(257)],
    ['an empty string', ''],
    ['a number', 1],
    ['an object', { toString: '1.0.0' }],
    ['a list', ['1.0.0']],
    ['null', null],
  ])('returns nothing for %s', (_kind, version) => {
    expect(versionOf(JSON.stringify({ version }))).toBeUndefined();
  });

  it('returns nothing when package.json is missing, malformed, or not an object', () => {
    expect(versionOf(undefined)).toBeUndefined();
    expect(versionOf('{')).toBeUndefined();
    expect(versionOf('null')).toBeUndefined();
  });

  it('does not follow a package.json link out of the package', () => {
    const outside = tempDir('hma-500-outside-');
    fs.writeFileSync(path.join(outside, 'package.json'), JSON.stringify({ version: '9.9.9' }));
    const dir = tempDir('hma-500-linked-');
    fs.symlinkSync(path.join(outside, 'package.json'), path.join(dir, 'package.json'));
    expect(scannedPackageVersion(dir)).toBeUndefined();
  });
});
