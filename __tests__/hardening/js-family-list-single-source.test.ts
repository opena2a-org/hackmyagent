/**
 * #548 — `scanner.ts` spelled the JavaScript family out by hand in two places
 * beside `JS_FAMILY_EXTENSIONS`: the set `findSourceFiles` filters on, and the
 * first six entries of the list UNICODE-STEGO walks. Neither is written inside
 * a `walkDirectory(...)` call, so the source check of
 * static-check-source-extensions.test.ts (#414) does not read them.
 *
 * Both now take those six entries from the constant. Three layers:
 *
 *   Source    — the six extensions are written out once in `scanner.ts`, at
 *               the constant.
 *   Walk      — `findSourceFiles` returns the same files from a tree holding
 *               every extension of the family, in both cases and nested.
 *   Check     — UNICODE-STEGO-001 is reported in a file of each of the
 *               thirteen extensions its walk lists.
 *
 * The expected lists are written here and not read from the scanner, so an
 * entry lost from the constant or from either place fails a test below.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';

const JS_FAMILY = ['.ts', '.js', '.mjs', '.cjs', '.tsx', '.jsx'] as const;

/** The extensions the UNICODE-STEGO walk lists: the family, then seven more. */
const STEGO_EXTENSIONS = [...JS_FAMILY, '.py', '.md', '.txt', '.yaml', '.yml', '.json', '.toml'] as const;

/** Extensions present in each fixture tree that belong to neither list. */
const OTHER_EXTENSIONS = ['.bin', '.sh', '.mts', '.html'] as const;

/** `const x = "a<U+200B>b";` — one zero-width space inside a string. */
const ZERO_WIDTH_LINE = Buffer.concat([
  Buffer.from('const x = "a'),
  Buffer.from([0xe2, 0x80, 0x8b]),
  Buffer.from('b";\n'),
]);

describe('#548 the JS-family list is written once in scanner.ts', () => {
  it('spells the six extensions out only at JS_FAMILY_EXTENSIONS', () => {
    const source = fs.readFileSync(path.join(__dirname, '../../src/hardening/scanner.ts'), 'utf8');
    const spelled = /'\.ts',\s*'\.js',\s*'\.mjs',\s*'\.cjs',\s*'\.tsx',\s*'\.jsx'/;
    const lines = source
      .split('\n')
      .map((line, i) => [i + 1, line.trim()] as const)
      .filter(([, line]) => spelled.test(line))
      .filter(([, line]) => !line.startsWith('*') && !line.startsWith('//'));

    expect(
      lines.map(([, line]) => line),
      `the JS family is written by hand at line(s) ${lines.map(([n]) => n).join(', ')}; ` +
        'spread JS_FAMILY_EXTENSIONS there',
    ).toEqual(["export const JS_FAMILY_EXTENSIONS = ['.ts', '.js', '.mjs', '.cjs', '.tsx', '.jsx'] as const;"]);
  });

  it('findSourceFiles filters on the constant and the stego walk starts from it', () => {
    const source = fs.readFileSync(path.join(__dirname, '../../src/hardening/scanner.ts'), 'utf8');
    expect(source).toMatch(/const sourceExtensions = new Set<string>\(JS_FAMILY_EXTENSIONS\);/);
    expect(source).toMatch(
      /const stegoExtensions = \[\.\.\.JS_FAMILY_EXTENSIONS, '\.py', '\.md', '\.txt', '\.yaml', '\.yml', '\.json', '\.toml'\];/,
    );
  });
});

describe('#548 findSourceFiles returns the same files as before', () => {
  it('returns every JS-family file, in either case and at any depth, and nothing else', async () => {
    const root = tempDir('hma-548-walk-');
    const nested = path.join(root, 'src', 'deep');
    fs.mkdirSync(nested, { recursive: true });

    const expected: string[] = [];
    for (const ext of JS_FAMILY) {
      for (const file of [
        path.join(root, `top${ext}`),
        path.join(root, `UPPER${ext.toUpperCase()}`),
        path.join(nested, `nested${ext}`),
      ]) {
        fs.writeFileSync(file, 'export {};\n');
        expected.push(file);
      }
    }
    for (const ext of [...STEGO_EXTENSIONS.slice(JS_FAMILY.length), ...OTHER_EXTENSIONS]) {
      fs.writeFileSync(path.join(root, `other${ext}`), 'x\n');
      fs.writeFileSync(path.join(nested, `other${ext}`), 'x\n');
    }

    const scanner = new HardeningScanner() as unknown as {
      findSourceFiles(dir: string, baseDir: string): Promise<string[]>;
    };
    const found = await scanner.findSourceFiles(root, root);

    expect([...found].sort()).toEqual([...expected].sort());
  });
});

describe('#548 the UNICODE-STEGO walk reads the same files as before', () => {
  it('reports UNICODE-STEGO-001 in a file of each listed extension, and in no other file', async () => {
    const root = tempDir('hma-548-stego-');
    fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({ name: 'p', version: '1.0.0' }));
    fs.mkdirSync(path.join(root, 'lib'));

    const expected: string[] = [];
    for (const ext of STEGO_EXTENSIONS) {
      const name = path.join('lib', `carrier${ext}`);
      fs.writeFileSync(path.join(root, name), ZERO_WIDTH_LINE);
      expected.push(name);
    }
    for (const ext of OTHER_EXTENSIONS) {
      fs.writeFileSync(path.join(root, 'lib', `carrier${ext}`), ZERO_WIDTH_LINE);
    }

    const result = await new HardeningScanner().scan({ targetDir: root });
    const reported = result.findings
      .filter((f) => f.checkId === 'UNICODE-STEGO-001' && !f.passed)
      .map((f) => f.file);

    expect([...reported].sort()).toEqual([...expected].sort());
  });
});
