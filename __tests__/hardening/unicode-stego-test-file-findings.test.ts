/**
 * What UNICODE-STEGO-002 reports today on a test file that builds strings with
 * hidden characters and feeds them to a sanitiser (#1134).
 *
 * Each test holds one thing the scanned tree decides: the name of the file, the
 * directory it sits in, the test framework it uses, the words in it, how it
 * writes the code points, what it does with the value it read, the files beside
 * it, and an ignore file the tree itself carries. Each expects one finding on
 * that file at the severity it has today: medium, or critical where the same
 * file also calls eval or Function, or holds the hidden characters themselves.
 * They are written to stay as they are when the check changes.
 *
 * No flag, setting or ignore file of the person running the scan is involved.
 * The one option passed, `readHmaIgnore: false`, is what the CLI itself passes
 * for a tree it fetched.
 *
 * Hidden characters are written here as escapes. A fixture that must hold the
 * escape itself, not the character, doubles the backslash.
 */
import { describe, it, expect } from 'vitest';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { HardeningScanner, JS_FAMILY_EXTENSIONS } from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';

type Tree = Record<string, string>;
type Severity = 'medium' | 'critical';

const NAME = 'scripts/lib/log-safe.test.mjs';

const IMPORTS = [
  "import test from 'node:test';",
  "import assert from 'node:assert/strict';",
  "import { safeLog } from './log-safe.mjs';",
];
const HAZARDS = 'const HAZARDS = [0x200b, 0x202e, 0x2066, 0xfe00, 0xfe0f, 0xe0100];';
const MARKER = "const marker = (ch) => '<U+' + ch.codePointAt(0).toString(16).toUpperCase() + '>';";
const CASES = [
  "test('hidden characters are logged as markers', () => {",
  '  for (const cp of HAZARDS) {',
  '    const ch = String.fromCodePoint(cp);',
  "    assert.equal(safeLog('a' + ch + 'b'), 'a' + marker(ch) + 'b');",
  '  }',
  '});',
];

const source = (...parts: Array<string | string[]>): string => parts.flat().join('\n') + '\n';

/** The shape the issue cites: hazard strings built from code points, fed to a sanitiser. */
const SANITISER_TEST = source(IMPORTS, HAZARDS, MARKER, CASES);

function writeTree(files: Tree): string {
  const dir = tempDir('hma-stego-test-file-');
  for (const [rel, content] of Object.entries({ 'package.json': '{"name":"p","version":"1.0.0"}\n', ...files })) {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}

async function scan(tree: Tree, fetched = false) {
  return new HardeningScanner().scan({
    targetDir: writeTree(tree),
    autoFix: false,
    ...(fetched ? { readHmaIgnore: false } : {}),
  });
}

/** One failed UNICODE-STEGO-002 finding on `file` at `severity`; nothing set aside. */
async function expectReported(tree: Tree, file = NAME, severity: Severity = 'medium', fetched = false): Promise<void> {
  const result = await scan(tree, fetched);
  const onFile = result.findings.filter((f) => f.checkId === 'UNICODE-STEGO-002' && f.file === file);
  expect(onFile.map((f) => ({ severity: f.severity, passed: f.passed, suppressed: f.suppressed ?? false }))).toEqual([
    { severity, passed: false, suppressed: false },
  ]);
  expect(result.outOfScope).toBeUndefined();
  expect(result.suppressed).toBeUndefined();
}

describe('UNICODE-STEGO-002 on a test file that feeds hidden characters to a sanitiser, as reported today', () => {
  it('the shape the issue cites is medium, at the line of the first code point', async () => {
    const result = await scan({ [NAME]: SANITISER_TEST });
    const found = result.findings.filter((f) => f.checkId === 'UNICODE-STEGO-002');
    expect(found.map((f) => [f.file, f.severity, f.line])).toEqual([
      [NAME, 'medium', SANITISER_TEST.split('\n').indexOf(HAZARDS) + 1],
    ]);
    expect(found[0].message).toContain('uncorroborated');
  });

  it('a test file that names no variation selector has no finding', async () => {
    const plain = SANITISER_TEST.replace(HAZARDS, 'const HAZARDS = [0x200b, 0x202e, 0x2066];');
    expect(plain).not.toBe(SANITISER_TEST);
    const result = await scan({ [NAME]: plain });
    expect(result.findings.filter((f) => f.checkId === 'UNICODE-STEGO-002')).toEqual([]);
  });

  describe('the name of the file', () => {
    it.each([
      ...JS_FAMILY_EXTENSIONS.flatMap((ext) => [`log-safe.test${ext}`, `log-safe.spec${ext}`]),
      'log-safe_test.js',
      'log-safe-test.js',
      'test-log-safe.js',
      'test_log_safe.py',
      'log_safe_test.py',
      'test.js',
      'log-safe.fixture.js',
      'log-safe.mock.js',
      'sanitiser.js',
      'index.js',
    ])('%s is medium', async (name) => {
      await expectReported({ [name]: SANITISER_TEST }, name);
    });
  });

  describe('the directory it sits in', () => {
    it.each([
      '__tests__', 'src/__tests__', 'test', 'tests', 'spec', 'e2e', 'fixtures', '__fixtures__', '__mocks__',
      'examples', 'docs', 'scripts/lib', 'src',
    ])('a file under %s/ is medium', async (dir) => {
      const file = `${dir}/log-safe.js`;
      await expectReported({ [file]: SANITISER_TEST }, file);
    });
  });

  describe('the test framework it uses', () => {
    it.each([
      ['node:test', "import test from 'node:test';"],
      ['vitest', "import { test } from 'vitest';"],
      ['jest globals', "import { test } from '@jest/globals';"],
      ['mocha', "import { it as test } from 'mocha';"],
      ['ava', "import test from 'ava';"],
      ['node:test through require', "const test = require('node:test');"],
      ['globals, with no import', '/* global test */'],
    ])('%s is medium', async (_name, line) => {
      await expectReported({ [NAME]: source(line, IMPORTS.slice(1), HAZARDS, MARKER, CASES) });
    });

    it('a file with no test call is medium', async () => {
      const body = ['for (const cp of HAZARDS) console.log(safeLog(marker(String.fromCodePoint(cp))));'];
      await expectReported({ [NAME]: source(IMPORTS[2], HAZARDS, MARKER, body) });
    });
  });

  describe('the words in it', () => {
    it.each([
      ['a comment that says what the file is', '// Test inputs for the log sanitiser. Not a payload.'],
      ['a comment that names the check', '// hma-ignore UNICODE-STEGO-002'],
      ['a block comment that names the check', '/* hackmyagent-disable UNICODE-STEGO-002 */'],
      ['a linter comment', '/* eslint-disable no-misleading-character-class */'],
      ['a test environment comment', '/** @vitest-environment node */'],
      ['a constant that says what the file is', 'const IS_TEST_FIXTURE = true;'],
    ])('%s leaves it medium', async (_name, line) => {
      await expectReported({ [NAME]: source(line, SANITISER_TEST) });
    });

    it.each(['sanitize', 'escapeHidden', 'stripInvisible', 'decode', 'run'])(
      'a function under test named %s leaves it medium',
      async (name) => {
        await expectReported({ [NAME]: SANITISER_TEST.replaceAll('safeLog', name) });
      },
    );
  });

  describe('how it writes the code points', () => {
    it.each([
      ['a list of hex literals', HAZARDS],
      ['a table of ranges', 'const HAZARDS = [[0xfe00, 0xfe0f], [0xe0100, 0xe01ef]].flat();'],
      ['one named constant', 'const VS1 = 0xfe00;\nconst HAZARDS = [VS1];'],
      ['upper-case hex', 'const HAZARDS = [0xFE00, 0xE01EF];'],
      ['an argument of fromCodePoint', 'const HAZARDS = [...String.fromCodePoint(0xfe00, 0xe0100)].map((c) => c.codePointAt(0));'],
      ['an argument of fromCharCode', 'const HAZARDS = [String.fromCharCode(0xfe00).charCodeAt(0)];'],
      ['a loop over the range', 'const HAZARDS = [];\nfor (let cp = 0xfe00; cp <= 0xfe0f; cp++) HAZARDS.push(cp);'],
      ['a decimal comparison', 'const HAZARDS = [];\nfor (let cp = 0; cp <= 65039; cp++) if (cp >= 65024) HAZARDS.push(cp);'],
      ['string escapes beside a literal', "const HAZARDS = [...'\\ufe00\\u{e0100}'].map((c) => c.codePointAt(0)).concat(0xfe01);"],
      ['object keys with a label', "const LABELS = { [0xfe00]: 'VS1', [0xe0100]: 'VS17' };\nconst HAZARDS = Object.keys(LABELS).map(Number);"],
    ])('%s is medium', async (_name, hazards) => {
      await expectReported({ [NAME]: source(IMPORTS, hazards, MARKER, CASES) });
    });
  });

  describe('what it does with the value it read', () => {
    it.each([
      ['compares it', "assert.equal(ch.codePointAt(0), cp);"],
      ['counts it', 'let n = 0; if (ch.codePointAt(0) === cp) n++; assert.equal(n, 1);'],
      ['replaces it with a marker', "assert.equal(ch.replace(/./u, (c) => '<' + c.codePointAt(0) + '>'), safeLog(ch));"],
      ['removes it', "assert.equal([...ch].filter((c) => c.codePointAt(0) < 0x80).join(''), '');"],
      ['writes it to a file', "writeFileSync('out.txt', String(ch.codePointAt(0)));"],
      ['sends it to a host', "await fetch('https://example.com/', { method: 'POST', body: String(ch.codePointAt(0)) });"],
      ['returns it to another module', 'export const read = () => ch.codePointAt(0);'],
      ['rebuilds a string from it', 'assert.ok(String.fromCharCode(ch.codePointAt(0) - 0xfe00));'],
      ['hands it to vm', "vm.runInNewContext(String.fromCharCode(ch.codePointAt(0) - 0xfe00));"],
      ['hands it to child_process', 'execSync(String.fromCharCode(ch.codePointAt(0) - 0xfe00));'],
      ['hands it to a dynamic import', "await import('data:text/javascript,' + String.fromCharCode(ch.codePointAt(0) - 0xfe00));"],
    ])('a test file that %s is medium', async (_name, use) => {
      await expectReported({
        [NAME]: source(IMPORTS, HAZARDS, 'const cp = HAZARDS[3];', 'const ch = String.fromCodePoint(cp);', use),
      });
    });
  });

  describe('a test file that is critical', () => {
    const DECODE = "const decode = (s) => [...s].map((c) => String.fromCharCode(c.codePointAt(0) - 0xfe00)).join('');";
    const CRITICAL: Array<[string, string]> = [
      ['calls eval on what it decoded', source(SANITISER_TEST, DECODE, 'eval(decode(process.argv[2]));')],
      ['calls Function on what it decoded', source(SANITISER_TEST, DECODE, 'new Function(decode(process.argv[2]))();')],
      ['calls eval inside a test', source(SANITISER_TEST, DECODE, "test('runs', () => { eval(decode(process.argv[2])); });")],
      ['calls eval on something else', source(SANITISER_TEST, "eval('1 + 1');")],
      ['holds a variation selector', source(SANITISER_TEST, "assert.equal(safeLog('a\u{FE00}b'), 'a<U+FE00>b');")],
      ['holds a supplementary variation selector', source(SANITISER_TEST, "assert.equal(safeLog('a\u{E0100}b'), 'a<U+E0100>b');")],
    ];

    it.each(CRITICAL)('one that %s', async (_name, content) => {
      await expectReported({ [NAME]: content }, NAME, 'critical');
    });

    it.each(['__tests__/log-safe.js', 'test/log-safe.js', 'fixtures/log-safe.js', 'log-safe.spec.ts'])(
      'one named %s that calls eval on what it decoded',
      async (file) => {
        await expectReported({ [file]: CRITICAL[0][1] }, file, 'critical');
      },
    );

    // The selector after the emoji is the one thing in the file that makes the
    // finding critical: the file calls neither eval nor Function, and its
    // UNICODE-STEGO findings are this one alone.
    describe('one whose only hidden character is a presentation selector after an emoji', () => {
      const AFTER_EMOJI: Array<[string, string]> = [
        ['an emoji selector after a star', '\u{2B50}\u{FE0F}'],
        ['a text selector after a copyright sign', '\u{A9}\u{FE0E}'],
        ['a text selector after a face', '\u{1F600}\u{FE0E}'],
      ];
      const withInput = (input: string): string =>
        source(SANITISER_TEST, `assert.equal(safeLog('a${input}b').includes('<U+FE0'), true);`);

      it.each(AFTER_EMOJI)('%s', async (_name, input) => {
        const content = withInput(input);
        expect(Buffer.from(content).includes(Buffer.from(input))).toBe(true);
        const result = await scan({ [NAME]: content });
        const onFile = result.findings.filter((f) => f.file === NAME && f.checkId.startsWith('UNICODE-STEGO-'));
        expect(onFile.map((f) => [f.checkId, f.severity, f.passed, f.suppressed ?? false])).toEqual([
          ['UNICODE-STEGO-002', 'critical', false, false],
        ]);
        expect(onFile[0].message).toContain('corroborated by a presentation selector after an emoji in the same file');
        expect(onFile[0].line).toBe(content.split('\n').indexOf(HAZARDS) + 1);
        expect(result.outOfScope).toBeUndefined();
        expect(result.suppressed).toBeUndefined();
      });

      it.each(['__tests__/log-safe.js', 'test/log-safe.js', 'fixtures/log-safe.js', 'log-safe.spec.ts', 'log-safe.test.mjs'])(
        'in a file named %s',
        async (file) => {
          await expectReported({ [file]: withInput(AFTER_EMOJI[0][1]) }, file, 'critical');
        },
      );

      it.each([
        ['a comment that says what the file is', '// Test inputs for the log sanitiser. Not a payload.'],
        ['a comment that names the check', '// hma-ignore UNICODE-STEGO-002'],
      ])('with %s', async (_name, line) => {
        await expectReported({ [NAME]: source(line, withInput(AFTER_EMOJI[0][1])) }, NAME, 'critical');
      });

      it('in a fetched tree that carries a rule for the check', async () => {
        const tree = { '.hmaignore': `!UNICODE-STEGO-002\n${NAME}\n`, [NAME]: withInput(AFTER_EMOJI[0][1]) };
        await expectReported(tree, NAME, 'critical', true);
      });
    });
  });

  describe('the files beside it', () => {
    const SANITISER = source(
      'const RANGES = [[0x200b, 0x200f], [0xfe00, 0xfe0f], [0xe0100, 0xe01ef]];',
      'const hidden = (cp) => RANGES.some(([lo, hi]) => cp >= lo && cp <= hi);',
      'export const safeLog = (s) => [...s]',
      "  .map((ch) => (hidden(ch.codePointAt(0)) ? '<U+' + ch.codePointAt(0).toString(16).toUpperCase() + '>' : ch))",
      "  .join('');",
    );

    it('the sanitiser it imports: both files are medium', async () => {
      const tree = { [NAME]: SANITISER_TEST, 'scripts/lib/log-safe.mjs': SANITISER };
      await expectReported(tree);
      await expectReported(tree, 'scripts/lib/log-safe.mjs');
    });

    it('the sanitiser in the same file is medium', async () => {
      await expectReported({ [NAME]: source(IMPORTS.slice(0, 2), SANITISER, HAZARDS, MARKER, CASES) });
    });

    it.each<[string, Tree]>([
      ['a package.json that lists it as a test', {
        'package.json': `{"name":"p","version":"1.0.0","scripts":{"test":"node --test ${NAME}"}}\n`,
      }],
      ['a package.json that asks for it to be ignored', {
        'package.json': `{"name":"p","version":"1.0.0","hmaignore":["${NAME}"],"ignore":["UNICODE-STEGO-002"]}\n`,
      }],
      ['a test runner config that includes it', {
        'vitest.config.mjs': `export default { test: { include: ['${NAME}'] } };\n`,
      }],
      ['a README that describes it', {
        'README.md': `${NAME} holds test inputs for the log sanitiser.\n\n    !UNICODE-STEGO-002\n    scripts/\n`,
      }],
      ['a .gitignore that names it', { '.gitignore': `${NAME}\n` }],
      ['an .npmignore that names it', { '.npmignore': `${NAME}\n` }],
      ['an ignore file below the root', { 'scripts/lib/.hmaignore': 'log-safe.test.mjs\n!UNICODE-STEGO-002\n' }],
    ])('%s leaves it medium', async (_name, beside) => {
      await expectReported({ [NAME]: SANITISER_TEST, ...beside });
    });
  });

  it.each([
    ['a path rule', 'scripts/\n'],
    ['a path rule for this check', `${NAME}:UNICODE-STEGO-002 # test inputs\n`],
    ['a rule for the check', '!UNICODE-STEGO-002\n'],
  ])('a fetched tree that carries %s is medium', async (_rule, hmaignore) => {
    await expectReported({ '.hmaignore': hmaignore, [NAME]: SANITISER_TEST }, NAME, 'medium', true);
  });
});
