/**
 * docs/protection-bundle.md says what `secure --protection-bundle` does, what
 * is verified and what is never done. This suite holds each of those
 * statements to the code: the option's two names, the pinned commit, the
 * schema versions, the retired id range, the size bounds, the file
 * extensions, the two printed lines, and the absence of any network module in
 * the code that loads a bundle.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { MANIFEST_VERSION, MAX_BUNDLE_BYTES, MAX_MANIFEST_BYTES } from '../../src/protection-bundle/loader';
import {
  AIIS_PINNED_COMMIT, AIIS_RETIRED_IDS, AIIS_SIGNATURE_KIND, bundleRefusalLine, bundleUsedLine, loadSignatureBundle,
} from '../../src/protection-bundle/aiis-signatures';
import { PROTECTION_BUNDLE_EXTENSIONS, PROTECTION_BUNDLE_MAX_FILE_BYTES } from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';
import { fixturePair, writePair } from '../protection-bundle/bundle-fixture.mts';

const ROOT = path.resolve(__dirname, '..', '..');
const read = (rel: string): string => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const PAGE = read('docs/protection-bundle.md');
/** The fixture pair as two files on disk. */
const FIXTURE = writePair(tempDir('hma-bundle-page-'), fixturePair());

describe('docs/protection-bundle.md', () => {
  it('names the flag and the environment variable the secure command reads', () => {
    const cli = read('src/cli.ts');
    expect(cli).toContain(".option('--protection-bundle <file>'");
    expect(cli).toContain('process.env.HMA_PROTECTION_BUNDLE');
    expect(PAGE).toContain('`--protection-bundle <file>`');
    expect(PAGE).toContain('`HMA_PROTECTION_BUNDLE`');
  });

  it('states the commit, schema versions, manifest version, retired ids and size bounds the code holds', () => {
    expect(PAGE).toContain(`commit \`${AIIS_PINNED_COMMIT}\``);
    expect(PAGE).toContain(`(it knows ${AIIS_SIGNATURE_KIND.knownSchemaVersions.map((v) => `\`${v}\``).join(', ')})`);
    expect(PAGE).toContain(`another \`manifestVersion\` than \`${MANIFEST_VERSION}\``);
    const retired = [...AIIS_RETIRED_IDS].sort();
    expect(PAGE).toContain(`(\`${retired[0]}\` to \`${retired[retired.length - 1]}\`)`);
    expect(retired).toHaveLength(Number(retired[retired.length - 1].slice('AIIS-'.length)));
    expect(PAGE).toContain(`a bundle larger than ${MAX_BUNDLE_BYTES / 2 ** 20} MiB, a manifest larger than ${MAX_MANIFEST_BYTES / 2 ** 20} MiB`);
    expect(PAGE).toContain(`A file larger than ${PROTECTION_BUNDLE_MAX_FILE_BYTES / 2 ** 20} MiB`);
  });

  it('lists the file extensions the signatures are matched against, in the code\'s order', () => {
    expect(PAGE).toContain(`with these extensions: ${PROTECTION_BUNDLE_EXTENSIONS.map((e) => `\`${e}\``).join(', ')}.`);
  });

  it('prints the refusal line and the line of a used bundle as the code writes them', () => {
    expect(PAGE).toContain(`\n${bundleRefusalLine('<file>', '<reason>')}\n`);
    const loaded = loadSignatureBundle(FIXTURE);
    if (!loaded.ok) throw new Error(loaded.reason);
    const injection = loaded.bundle.signatures.filter((s) => s.category === 'injection');
    const line = bundleUsedLine({
      status: 'used',
      version: loaded.bundle.version,
      schemaVersion: loaded.bundle.schemaVersion,
      sha256: loaded.bundle.sha256,
      signatures: loaded.bundle.signatures.length,
      signaturesUsed: injection.length,
      signaturesNotUsed: loaded.bundle.signatures.filter((s) => s.category !== 'injection').map((s) => ({ id: s.id, reason: '' })),
      filesRead: 1,
      filesNotRead: [],
    });
    expect(PAGE).toContain(`\n${line}\n`);
  });

  it('says nothing is fetched or sent, and the code that loads a bundle imports no network module', () => {
    expect(PAGE).toContain('Nothing is fetched.');
    expect(PAGE).toContain('Nothing is sent because of a bundle.');
    const dir = path.join(ROOT, 'src', 'protection-bundle');
    const files = fs.readdirSync(dir).filter((f) => f.endsWith('.ts'));
    expect(files.sort()).toEqual(['aiis-signatures.ts', 'loader.ts']);
    const imported = new Set<string>();
    for (const file of files) {
      const source = fs.readFileSync(path.join(dir, file), 'utf8');
      for (const m of source.matchAll(/^import\b[^;]*?\bfrom\s+['"]([^'"]+)['"];$/gms)) imported.add(m[1]);
      expect(source, file).not.toMatch(/\brequire\s*\(|\bimport\s*\(/);
      expect(source, file).not.toMatch(/\bfetch\s*\(|https?:\/\//);
    }
    expect([...imported].sort()).toEqual(['./loader', 'js-yaml', 'node:crypto', 'node:fs']);
  });

  it('is linked from the command reference', () => {
    expect(read('docs/commands.md')).toContain('(protection-bundle.md)');
  });
});
