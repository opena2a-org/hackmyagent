/**
 * `check <npm-package>` names the version it scanned.
 *
 * The reader takes the version from the unpacked tarball's own manifest and
 * yields nothing for a manifest that cannot name one, so the header reads as
 * it did before rather than printing a wrong or empty version.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { readNpmPackageVersion, NPM_MANIFEST_MAX_BYTES, NPM_VERSION_MAX_LENGTH } from '../../src/check/npm-package-version';
import { tempDir } from '../helpers/temp-dir';

function dirWithManifest(content: string | undefined): string {
  const dir = tempDir('hma-npm-version-');
  if (content !== undefined) fs.writeFileSync(path.join(dir, 'package.json'), content);
  return dir;
}

describe('readNpmPackageVersion', () => {
  it('returns the version the manifest states', async () => {
    expect(await readNpmPackageVersion(dirWithManifest('{"name":"express","version":"4.21.2"}'))).toBe('4.21.2');
  });

  it('keeps a prerelease and build suffix whole', async () => {
    expect(await readNpmPackageVersion(dirWithManifest('{"version":"5.0.0-beta.3+build.7"}'))).toBe('5.0.0-beta.3+build.7');
  });

  it('trims surrounding whitespace', async () => {
    expect(await readNpmPackageVersion(dirWithManifest('{"version":"  1.2.3\\n"}'))).toBe('1.2.3');
  });

  it.each([
    ['no manifest', undefined],
    ['a manifest that is not JSON', '{ not json'],
    ['a manifest that is an array', '["1.0.0"]'],
    ['a manifest that is a string', '"1.0.0"'],
    ['a manifest with no version', '{"name":"x"}'],
    ['a numeric version', '{"version":1}'],
    ['an object version', '{"version":{"v":"1.0.0"}}'],
    ['an empty version', '{"version":""}'],
    ['a whitespace-only version', '{"version":"   "}'],
  ])('returns undefined for %s', async (_label, content) => {
    expect(await readNpmPackageVersion(dirWithManifest(content))).toBeUndefined();
  });

  it('does not follow a package.json link out of the unpacked tree', async () => {
    const outside = dirWithManifest('{"version":"9.9.9"}');
    const dir = tempDir('hma-npm-version-');
    fs.symlinkSync(path.join(outside, 'package.json'), path.join(dir, 'package.json'));
    expect(await readNpmPackageVersion(dir)).toBeUndefined();
  });

  it('follows a package.json link that stays inside the unpacked tree', async () => {
    const dir = tempDir('hma-npm-version-');
    fs.writeFileSync(path.join(dir, 'real.json'), '{"version":"2.0.0"}');
    fs.symlinkSync(path.join(dir, 'real.json'), path.join(dir, 'package.json'));
    expect(await readNpmPackageVersion(dir)).toBe('2.0.0');
  });

  it('returns undefined when package.json is a directory', async () => {
    const dir = tempDir('hma-npm-version-');
    fs.mkdirSync(path.join(dir, 'package.json'));
    expect(await readNpmPackageVersion(dir)).toBeUndefined();
  });

  it('does not read a manifest larger than any real one', async () => {
    const pad = ' '.repeat(NPM_MANIFEST_MAX_BYTES);
    expect(await readNpmPackageVersion(dirWithManifest(`{"version":"1.0.0"}${pad}`))).toBeUndefined();
  });

  it('returns undefined for a version longer than any real one', async () => {
    const long = '1.'.padEnd(NPM_VERSION_MAX_LENGTH + 1, '0');
    expect(await readNpmPackageVersion(dirWithManifest(JSON.stringify({ version: long })))).toBeUndefined();
    const atLimit = '1.'.padEnd(NPM_VERSION_MAX_LENGTH, '0');
    expect(await readNpmPackageVersion(dirWithManifest(JSON.stringify({ version: atLimit })))).toBe(atLimit);
  });
});
