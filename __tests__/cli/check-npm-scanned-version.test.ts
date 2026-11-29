/**
 * `check <npm-package>` prints the version it scanned, in the text
 * header and in the `--json` document.
 *
 * The tarball is built here and handed to the CLI by a stand-in `npm` placed
 * first on PATH, which answers `npm pack <name> --pack-destination <dir>` the
 * way npm does: it writes the tarball into the directory and prints its file
 * name. `--no-registry` keeps the run off the network.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as zlib from 'node:zlib';
import { assertDistFreshIfPresent, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { tarBytes } from '../helpers/archive-fixtures';

beforeAll(assertDistFreshIfPresent);

const PKG = 'hma-scanned-version-fixture';
const VERSION = '3.14.15';

function fakeNpmBin(manifest: string): string {
  const root = tempDir('hma-npm-version-e2e-');
  const tgz = path.join(root, `${PKG}-${VERSION}.tgz`);
  fs.writeFileSync(tgz, zlib.gzipSync(tarBytes([
    { name: 'package/package.json', kind: 'file', data: Buffer.from(manifest) },
    { name: 'package/index.js', kind: 'file', data: Buffer.from('module.exports = (a, b) => a + b;\n') },
  ])));
  const bin = path.join(root, 'bin');
  fs.mkdirSync(bin);
  const npm = path.join(bin, 'npm');
  fs.writeFileSync(npm, `#!${process.execPath}
const fs = require('node:fs');
const path = require('node:path');
const args = process.argv.slice(2);
const dest = args[args.indexOf('--pack-destination') + 1];
if (args[0] !== 'pack' || !dest) { process.stderr.write('unsupported\\n'); process.exit(1); }
fs.copyFileSync(${JSON.stringify(tgz)}, path.join(dest, ${JSON.stringify(path.basename(tgz))}));
process.stdout.write(${JSON.stringify(path.basename(tgz))} + '\\n');
`);
  fs.chmodSync(npm, 0o755);
  return bin;
}

function run(bin: string, extra: string[]) {
  return spawnSync(process.execPath, [CLI, 'check', PKG, '--no-registry', ...extra], {
    encoding: 'utf-8',
    timeout: 240_000,
    env: {
      ...process.env,
      PATH: `${bin}${path.delimiter}${process.env.PATH ?? ''}`,
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      HOME: tempDir('hma-home-'),
    },
  });
}

describe('check <npm-package> names the scanned version', () => {
  const manifest = JSON.stringify({ name: PKG, version: VERSION, main: 'index.js' });

  it('prints the version in the text header', () => {
    const r = run(fakeNpmBin(manifest), []);
    expect(r.stderr).not.toMatch(/^Error:/m);
    const header = r.stdout.split('\n').find((l) => l.includes(PKG));
    expect(header, r.stdout + r.stderr).toBeDefined();
    expect(header).toContain(`v${VERSION}`);
  }, 300_000);

  it('carries the version in the --json document', () => {
    const r = run(fakeNpmBin(manifest), ['--json']);
    const doc = JSON.parse(r.stdout);
    expect(doc.name).toBe(PKG);
    expect(doc.version).toBe(VERSION);
  }, 300_000);

  it('renders a version holding control characters visibly, on one line', () => {
    const hostile = JSON.stringify({ name: PKG, version: '1.0.0\u001b[2J\nX' });
    const r = run(fakeNpmBin(hostile), []);
    expect(r.stdout).not.toContain('\u001b[2J');
    const header = r.stdout.split('\n').find((l) => l.includes(PKG));
    expect(header).toContain('v1.0.0\\e[2J\\nX');
  }, 300_000);
});
