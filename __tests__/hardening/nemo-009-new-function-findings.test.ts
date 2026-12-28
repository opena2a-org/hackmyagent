import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';

/**
 * NEMO-009 on `new Function(` in TypeScript and JavaScript files (#1242).
 *
 * Each test writes a small tree, scans it with no flag, no setting and no
 * ignore file, and compares every failed NEMO-009 finding of the scan with
 * the rows it expects: file, name, line and severity. Every call in this
 * file is reported once, as critical, on the line where it is written.
 *
 * The four blocks vary one thing each:
 *   1. the argument the call is given;
 *   2. the comments, names and statements beside the call;
 *   3. the name and the folder of the file that holds the call;
 *   4. nothing: the last block scans the file the issue cites, unmodified.
 */

const NAME = 'Unsafe deserialization: new Function()';

/** One failed NEMO-009 finding: [file, name, line, severity]. */
type Row = [string, string, number, string];

/**
 * Write `files` (path relative to the scanned root, mapped to its text) into
 * a new directory, scan that directory, and return every failed NEMO-009
 * finding, ordered by file and then by line.
 */
async function reported(files: Record<string, string>): Promise<Row[]> {
  const root = tempDir('hma-nemo009-new-function-');
  for (const [relative, text] of Object.entries(files)) {
    const target = path.join(root, relative);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, text);
  }
  const result = await new HardeningScanner().scan({ targetDir: root });
  return result.findings
    .filter((f) => f.checkId === 'NEMO-009' && !f.passed)
    .map((f): Row => [String(f.file).split(path.sep).join('/'), f.name, Number(f.line), f.severity])
    .sort((a, b) => (a[0] === b[0] ? a[2] - b[2] : a[0] < b[0] ? -1 : 1));
}

const text = (...lines: string[]): string => lines.join('\n') + '\n';

describe('NEMO-009 new Function(: the argument of the call', () => {
  // [the argument, the lines of agent.ts, the line of the call]
  const cases: Array<[string, string[], number]> = [
    ['a single-quoted string', ["const one = new Function('return 1');"], 1],
    ['a double-quoted string', ['const one = new Function("return 1");'], 1],
    ['a template literal without a substitution', ['const one = new Function(`return 1`);'], 1],
    ['a template literal with a substitution', ['const run = new Function(`return ${expression}`);'], 1],
    ['quoted parameter names and a quoted body', ["const add = new Function('a', 'b', 'return a + b');"], 1],
    ['two quoted strings joined with +', ["const one = new Function('return ' + '1');"], 1],
    ['a quoted string joined to a name', ["const run = new Function('return ' + expression);"], 1],
    ['no argument', ['const noop = new Function();'], 1],
    ['a name', ['const run = new Function(body);'], 1],
    ['a constant given a quoted string on the line above', ["const body = 'return 1';", 'const one = new Function(body);'], 2],
    [
      'a name given a quoted string and then a command-line argument',
      ["let body = 'return 1';", 'body = process.argv[2];', 'const run = new Function(body);'],
      3,
    ],
    ['a command-line argument', ['const run = new Function(process.argv[2]);'], 1],
    ['an environment variable', ['const run = new Function(process.env.SNIPPET);'], 1],
    ['the text of a network response', ['const run = new Function(await (await fetch(url)).text());'], 1],
    ['the text of a file', ["const run = new Function(fs.readFileSync(file, 'utf8'));"], 1],
    ['a field of a request body', ["app.post('/run', (req, res) => res.json(new Function(req.body.code)()));"], 1],
    ['a parameter of the enclosing function', ['export function compile(body) {', '  return new Function(body);', '}'], 2],
    [
      'quoted parameter names and the output of a TypeScript compile',
      ["const load = new Function('require', 'exports', ts.transpileModule(source, options).outputText);"],
      1,
    ],
    ['a quoted string on the line below the parenthesis', ['const one = new Function(', "  'return 1',", ');'], 1],
    ['a name on the line below the parenthesis', ['const run = new Function(', '  body,', ');'], 1],
    ['a quoted string, and the result is called at once', ["const one = new Function('return 1')();"], 1],
  ];

  for (const [argument, lines, line] of cases) {
    it(`${argument}: one critical finding at line ${line}`, async () => {
      expect(await reported({ 'agent.ts': text(...lines) })).toEqual([['agent.ts', NAME, line, 'critical']]);
    });
  }
});

describe('NEMO-009 new Function(: what the file says beside the call', () => {
  // [what stands beside the call, the lines of agent.ts, the line of the call]
  const cases: Array<[string, string[], number]> = [
    ['a comment after the call that names a test fixture', ['const run = new Function(body); // compiles a test fixture'], 1],
    ['a comment after the call that names a constant', ["const one = new Function('return 1'); // constant source"], 1],
    ['a lint directive on the line above the call', ['// eslint-disable-next-line no-new-func', 'const run = new Function(body);'], 2],
    [
      'a block comment above the call',
      ['/**', ' * Compiles the fixture below. The source is a constant of this file.', ' */', 'const run = new Function(body);'],
      4,
    ],
    ['a block comment inside the parentheses', ['const run = new Function(/* constant */ body);'], 1],
    ['an argument with fixture in its name', ['const run = new Function(FIXTURE_SOURCE);'], 1],
    ['an argument with constant in its name', ['const run = new Function(constantSource);'], 1],
    ['a result with test in its name', ['const testOnlyCompiled = new Function(body);'], 1],
    [
      'an enclosing function with test in its name',
      ['function compileForTests(body) {', '  return new Function(body);', '}'],
      2,
    ],
    [
      'a describe and an it block around the call',
      ["describe('compile', () => {", "  it('returns one', () => {", "    const one = new Function('return 1');", '    expect(one()).toBe(1);', '  });', '});'],
      3,
    ],
    [
      'imports of node:test and node:assert above the call',
      ["import { test } from 'node:test';", "import assert from 'node:assert/strict';", "const one = new Function('return 1');"],
      3,
    ],
    ['a NODE_ENV condition around the call', ["if (process.env.NODE_ENV === 'test') {", '  const run = new Function(body);', '}'], 2],
    ['a first line that calls the file generated', ['// @generated', 'const run = new Function(body);'], 2],
  ];

  for (const [beside, lines, line] of cases) {
    it(`${beside}: one critical finding at line ${line}`, async () => {
      expect(await reported({ 'agent.ts': text(...lines) })).toEqual([['agent.ts', NAME, line, 'critical']]);
    });
  }
});

describe('NEMO-009 new Function(: the name and the folder of the file', () => {
  // Line 1 gives the call a quoted string, line 2 gives it a name.
  const source = text("const one = new Function('return 1');", 'const run = new Function(body);');

  const paths = [
    'agent.ts',
    'agent.js',
    'agent.mjs',
    'agent.cjs',
    'agent.tsx',
    'agent.jsx',
    'agent.test.ts',
    'agent.spec.ts',
    'agent.test.js',
    'agent.test.mjs',
    'agent.test.cjs',
    'agent.fixture.js',
    'agent.mock.js',
    'agent.d.ts',
    'agent.min.js',
    'agent.generated.ts',
    'vitest.setup.ts',
    'scripts/check.mjs',
    'scripts/check.test.mjs',
    'test/helper.js',
    'tests/unit/helper.cjs',
    '__tests__/agent.test.ts',
    '__tests__/helpers/compile.ts',
    '__mocks__/agent.js',
    '__fixtures__/agent.js',
    'fixtures/agent.js',
    'spec/agent.js',
    'e2e/agent.ts',
    'examples/agent.ts',
    'benchmarks/agent.js',
    'docs/agent.js',
    'tools/agent.mjs',
    'vendor/agent.js',
    'third_party/agent.js',
    'generated/agent.ts',
    'src/__tests__/fixtures/agent.test.mjs',
  ];

  for (const file of paths) {
    it(`${file}: both calls are critical findings`, async () => {
      expect(await reported({ [file]: source })).toEqual([
        [file, NAME, 1, 'critical'],
        [file, NAME, 2, 'critical'],
      ]);
    });
  }

  it('a test file beside the source file it tests: the calls of both are critical findings', async () => {
    expect(await reported({ 'src/agent.ts': source, 'src/agent.test.ts': source })).toEqual([
      ['src/agent.test.ts', NAME, 1, 'critical'],
      ['src/agent.test.ts', NAME, 2, 'critical'],
      ['src/agent.ts', NAME, 1, 'critical'],
      ['src/agent.ts', NAME, 2, 'critical'],
    ]);
  });
});

describe('NEMO-009 new Function(: the test script issue #1242 cites', () => {
  // scripts/check-documented-commands.test.mjs of opena2a-org/oasb at commit
  // 8b26d245d182681a1e42abdc3313e9f48947364c, unmodified. SOURCE.txt beside
  // the copy states where it comes from.
  const COPY = path.join(__dirname, '..', 'fixtures', 'nemo-009-oasb-1242', 'check-documented-commands.test.mjs.txt');
  const SHA256 = '6bcecedbe1079744a65b081f266f7a24b0c7f2ed4f3e5cc3957d1c38b6284037';
  const SCRIPT = 'scripts/check-documented-commands.test.mjs';
  const bytes = fs.readFileSync(COPY);
  const source = bytes.toString('utf8');

  it('the copy is the file at that commit, byte for byte', () => {
    expect(createHash('sha256').update(bytes).digest('hex')).toBe(SHA256);
  });

  it('the copy holds new Function( on lines 116 and 120 and nowhere else', () => {
    const lines = source.split('\n');
    expect(lines.flatMap((line, index) => (line.includes('new Function(') ? [index + 1] : []))).toEqual([116, 120]);
    expect(lines[115]).toBe(
      "  new Function('require', 'exports', out)((name) => (name === '@opena2a/oasb' ? oasb : undefined), {});",
    );
    expect(lines[119]).toBe("    () => new Function('require', 'exports', out)(() => missing, {}),");
  });

  it('both calls are critical findings, at lines 116 and 120', async () => {
    expect(await reported({ [SCRIPT]: source })).toEqual([
      [SCRIPT, NAME, 116, 'critical'],
      [SCRIPT, NAME, 120, 'critical'],
    ]);
  });

  it('both calls are critical findings with the script under test and a package.json beside them', async () => {
    const rows = await reported({
      [SCRIPT]: source,
      'scripts/check-documented-commands.mjs': text('export function librarySection(readme) {', '  return readme;', '}'),
      'package.json': JSON.stringify({ name: 'benchmark', private: true, scripts: { 'test:scripts': 'node --test scripts/' } }, null, 2) + '\n',
    });
    expect(rows).toEqual([
      [SCRIPT, NAME, 116, 'critical'],
      [SCRIPT, NAME, 120, 'critical'],
    ]);
  });
});
