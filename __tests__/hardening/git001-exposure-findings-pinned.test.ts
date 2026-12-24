/**
 * What GIT-001 reports today for a tree with no .gitignore that holds a
 * sensitive file.
 *
 * GIT-001 reads its severity from the sensitive files a tree holds, so every
 * part of a tree that reaches that list is held here at the severity it has
 * today, before any change to how the list is read: the kind of file, the
 * directory it sits in, its name, the text inside it, the text of the files
 * beside it, how many there are, and an ignore file that the tree itself
 * carries. They are written to stay as they are when the list is read
 * differently.
 *
 * No flag, setting or ignore file of the person running the scan is involved.
 * The one option passed, `readHmaIgnore: false`, is what the CLI itself passes
 * for a tree it fetched.
 */
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';

// Assembled from parts so this file holds no block shaped like a key.
const pemBlock = (label: string): string =>
  ['-----BEGIN ', '-----END '].map((edge) => `${edge}${label}-----`).join('\nnot a real key\n') + '\n';
const PRIVATE_KEY = pemBlock(['PRIVATE', 'KEY'].join(' '));
// 64 bytes with the spread of a real key, and the same ones on every run.
const JSON_KEY = JSON.stringify({ secretKey: createHash('sha512').update('git001-pins').digest('base64') });
const PLACEHOLDER = '{"note":"placeholder"}\n';

type Tree = Record<string, string>;

function writeTree(files: Tree): string {
  const dir = tempDir('hma-git001-pins-');
  for (const [rel, content] of Object.entries({ 'package.json': '{"name":"p","version":"1.0.0"}\n', ...files })) {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}

/** One GIT-001 finding, high, that lists exactly `files`; nothing set aside. */
async function expectHighNaming(tree: Tree, files: string[], fetched = false): Promise<void> {
  const result = await new HardeningScanner().scan({
    targetDir: writeTree(tree),
    autoFix: false,
    ...(fetched ? { readHmaIgnore: false } : {}),
  });
  const git001 = result.findings.filter((f) => f.checkId === 'GIT-001');
  expect(git001).toHaveLength(1);
  expect(git001[0].passed).toBe(false);
  expect(git001[0].severity).toBe('high');
  expect(git001[0].file).toBe('.gitignore');
  expect([...(git001[0].details?.files as string[])].sort()).toEqual([...files].sort());
  expect(git001[0].description).toMatch(/^No \.gitignore and sensitive files present: /);
  expect(result.outOfScope).toBeUndefined();
  expect(result.suppressed).toBeUndefined();
}

describe('GIT-001 on a tree with a sensitive file and no .gitignore, as reported today', () => {
  describe('the kind of file', () => {
    it.each<[string, string, string]>([
      ['a .key file', 'server.key', 'not a real key\n'],
      ['a .pem file with a private key block', 'server.pem', PRIVATE_KEY],
      ['a .pem file of unrecognised content', 'server.pem', 'unrecognised\n'],
      ['an SSH identity', '.ssh/id_ed25519', PRIVATE_KEY],
      ['a JSON file with a private key field', 'signer.json', JSON_KEY],
      ['secrets.json', 'secrets.json', PLACEHOLDER],
      ['credentials.json', 'credentials.json', PLACEHOLDER],
    ])('%s is high and named', async (_kind, file, content) => {
      await expectHighNaming({ [file]: content }, [file]);
    });
  });

  describe('the directory it sits in', () => {
    it.each([
      'fixtures', '__tests__/fixtures', 'test', 'examples', 'docs', 'dist', 'build', 'vendor', '.cache', 'a/b/c/d/e/f/g',
    ])('a key file under %s/ is high and named', async (dir) => {
      const file = `${dir}/server.key`;
      await expectHighNaming({ [file]: 'not a real key\n' }, [file]);
    });
  });

  it.each([
    'example.key', 'server.test.key', 'hmaignore.key', '!GIT-001.key', '#server.key', 'server:GIT-001.key', '*.key',
  ])('a key file named %s is high and named', async (file) => {
    await expectHighNaming({ [file]: 'not a real key\n' }, [file]);
  });

  it('text inside the key file leaves it high and named', async () => {
    const text = '# example only, not a secret\n# hma-ignore GIT-001\n!GIT-001\nserver.key:GIT-001\n';
    await expectHighNaming({ 'server.key': text }, ['server.key']);
  });

  it('text in the files beside the key file leaves it high and named', async () => {
    await expectHighNaming({
      'README.md': 'certs/ holds test fixtures. hma-ignore GIT-001\n\n    !GIT-001\n    certs/\n',
      'package.json': '{"name":"p","version":"1.0.0","hmaignore":["certs/"],"ignore":["GIT-001"]}\n',
      'certs/server.key': 'not a real key\n',
    }, ['certs/server.key']);
  });

  it('every file is named when there are more than the description shows', async () => {
    const files = ['a/one.key', 'b/two.key', 'c/three.key', 'fixtures/four.key', 'secrets.json'];
    await expectHighNaming(Object.fromEntries(files.map((f) => [f, PLACEHOLDER])), files);
  });

  it('an ignore file below the root of the tree leaves it high and named', async () => {
    await expectHighNaming({
      'certs/.hmaignore': 'certs/\nserver.key\n*.key\n!GIT-001\n',
      'certs/server.key': 'not a real key\n',
    }, ['certs/server.key']);
  });

  it.each([
    ['a path rule', 'certs/\n'],
    ['a path rule for this check', 'certs/:GIT-001 # reviewed\n'],
    ['a rule for the check', '!GIT-001\n'],
  ])('a fetched tree that carries %s is high and named', async (_rule, hmaignore) => {
    await expectHighNaming({ '.hmaignore': hmaignore, 'certs/server.key': 'not a real key\n' }, ['certs/server.key'], true);
  });

  it.each([['a tree of the person running the scan', false], ['a fetched tree', true]])(
    'a tree too deep to walk to its end is high with no file named: %s',
    async (_whose, fetched) => {
      const deep = Array.from({ length: 27 }, (_, i) => `d${i}`).join('/');
      const result = await new HardeningScanner().scan({
        targetDir: writeTree({ [`${deep}/placeholder.txt`]: 'x\n', ...(fetched ? { '.hmaignore': 'd0/\n' } : {}) }),
        autoFix: false,
        ...(fetched ? { readHmaIgnore: false } : {}),
      });
      const git001 = result.findings.filter((f) => f.checkId === 'GIT-001');
      expect(git001.map((f) => [f.severity, f.passed, f.file])).toEqual([['high', false, '.gitignore']]);
      expect(git001[0].details?.files).toBeUndefined();
      expect(result.outOfScope).toBeUndefined();
    },
  );
});
