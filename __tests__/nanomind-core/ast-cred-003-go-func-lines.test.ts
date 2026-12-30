/**
 * A credential on or beside a Go declaration is reported by AST-CRED-003.
 *
 * The rule reads the bytes that follow a credential noun, and the line of a
 * `func`, `type`, `const` or `var` is read like any other line. Each test below
 * puts one credential-shaped value in one position of a file (the declared
 * name, a parameter, the body, a comment, a string that holds a declaration, a
 * file that is not Go) and expects the finding, its severity and its line, with
 * no flag, setting or ignore file.
 *
 * A long test name made of words is reported by the same route, for example
 * `func TestVerifyOIDCTokenAcceptsATokenFromTheConfiguredIssuer(t *testing.T)`
 * in `internal/application/build_attestation_oidc_test.go`. That report is a
 * false positive. It is not asserted here, so these tests hold the reports of
 * real values and stay as they are when the false positive is corrected.
 *
 * The values are drawn at run time from a fixed seed, so no credential-shaped
 * literal sits in the repository and every run draws the same ones. The seed is
 * in the name of the outer block, so a failure prints it.
 */

import { describe, it, expect } from 'vitest';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';
import { tempDir } from '../helpers/temp-dir';

const SEED = 0x4117;
const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const UPPER = LOWER.toUpperCase();
const DIGITS = '0123456789';
const LETTERS = UPPER + LOWER;
const MIXED = LETTERS + DIGITS;

/** Marker words the scanner reads as a placeholder or a test value. */
const MARKER = /FAKE|EXAMPLE|PLACEHOLDER|TEST|DUMMY|SAMPLE|XXX|YOUR|DEMO|FIXTURE/i;

/** mulberry32 from the fixed seed. */
let state = SEED;
function nextIndex(size: number): number {
  state = (state + 0x6d2b79f5) | 0;
  let t = Math.imul(state ^ (state >>> 15), 1 | state);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) % size;
}

/** `n` characters drawn from `alphabet`, starting with a letter, with no marker word. */
function draw(n: number, alphabet: string): string {
  for (;;) {
    let s = '';
    for (let i = 0; i < n; i++) s += alphabet[nextIndex(alphabet.length)];
    if (/^[A-Za-z]/.test(s) && !MARKER.test(s)) return s;
  }
}

/** Drawn groups of letters, each with a capital first: a value laid out as a Go name is. */
function drawCamel(groups: number, width: number): string {
  for (;;) {
    const s = Array.from({ length: groups }, () => draw(1, UPPER) + draw(width - 1, LOWER)).join('');
    if (!MARKER.test(s)) return s;
  }
}

const mixedCase = draw(48, MIXED);
const lettersOnly = draw(48, LETTERS);
const lowerAndDigits = draw(48, LOWER + DIGITS);
const hexDigits = draw(64, 'abcdef' + DIGITS);
const camelGroups = drawCamel(8, 6);
const underscoreGroups = Array.from({ length: 7 }, () => draw(6, MIXED)).join('_');
const githubToken = `ghp_${draw(36, MIXED)}`;

interface Reported {
  severity: string;
  file: string | undefined;
  line: number | undefined;
}

/** The failing AST-CRED-003 findings of the real semantic pipeline over one file. */
async function reported(file: string, lines: string[]): Promise<Reported[]> {
  const dir = tempDir('hma-go-func-');
  mkdirSync(dirname(join(dir, file)), { recursive: true });
  writeFileSync(join(dir, file), `${lines.join('\n')}\n`, 'utf-8');
  const result = await runNanoMindScan(dir, []);
  return result.mergedFindings
    .filter(f => !f.passed && f.checkId === 'AST-CRED-003')
    .map(f => ({ severity: f.severity, file: f.file, line: f.line }));
}

interface Position {
  name: string;
  file?: string;
  lines: string[];
  /** 1-based line of the value. */
  line: number;
  severity?: string;
}

const GO = 'internal/application/client.go';
const GO_TEST = 'internal/application/build_attestation_oidc_test.go';
const PKG = 'package application';

const SHAPES: Array<[string, string, string?]> = [
  ['a mixed-case value', mixedCase],
  ['a value of letters only', lettersOnly],
  ['a value of lowercase letters and digits', lowerAndDigits],
  ['a value of hexadecimal digits', hexDigits],
  ['drawn groups of letters, each with a capital first', camelGroups],
  ['drawn groups joined by underscores', underscoreGroups],
  ['a GitHub token', githubToken, 'critical'],
];

const VALUE_IS_THE_NAME: Position[] = [
  ...SHAPES.map(([name, value, severity]): Position => ({
    name: `${name}, as the function name`,
    lines: [PKG, '', '// token', `func ${value}() {}`],
    line: 4,
    severity,
  })),
  ...SHAPES.map(([name, value, severity]): Position => ({
    name: `${name}, after Test and the word Token in a test name`,
    file: GO_TEST,
    lines: [PKG, '', `func TestToken_${value}(t *testing.T) {}`],
    line: 3,
    severity,
  })),
  {
    name: 'a value joined to the word Token with no separator',
    file: GO_TEST,
    lines: [PKG, '', `func TestToken${mixedCase}(t *testing.T) {}`],
    line: 3,
  },
  {
    name: 'a method name',
    lines: [PKG, '', `func (s *TokenStore) ${mixedCase}() {}`],
    line: 3,
  },
  {
    name: 'a function with type parameters',
    lines: [PKG, '', '// token', `func ${mixedCase}[T any](v T) {}`],
    line: 4,
  },
  {
    name: 'a func followed by a tab',
    lines: [PKG, '', '// token', `func\t${mixedCase}() {}`],
    line: 4,
  },
  {
    name: 'a func with no parameter list',
    lines: [PKG, '', '// token', `func ${mixedCase}`],
    line: 4,
  },
  {
    name: 'a type name',
    lines: [PKG, '', '// token', `type ${mixedCase} struct{}`],
    line: 4,
  },
  {
    name: 'a const name',
    lines: [PKG, '', '// token', `const ${mixedCase} = 1`],
    line: 4,
  },
  {
    name: 'a var name',
    lines: [PKG, '', '// token', `var ${mixedCase} int`],
    line: 4,
  },
  {
    name: 'a call to a function',
    lines: [PKG, '', 'func run() {', `\ttoken := ${mixedCase}()`, '}'],
    line: 4,
  },
];

const LONG_TEST_NAME = 'TestVerifyOIDCTokenAcceptsATokenFromTheConfiguredIssuer';

const VALUE_IS_A_PARAMETER: Position[] = [
  ...SHAPES.map(([name, value, severity]): Position => ({
    name: `${name}, as the name of a parameter after a parameter named token`,
    lines: [PKG, '', `func connect(token string, ${value} int) {}`],
    line: 3,
    severity,
  })),
  ...SHAPES.map(([name, value, severity]): Position => ({
    name: `${name}, as the name of a parameter of a test in a _test.go file`,
    file: GO_TEST,
    lines: [PKG, '', `func TestToken(t *testing.T, ${value} string) {}`],
    line: 3,
    severity,
  })),
  ...SHAPES.map(([name, value, severity]): Position => ({
    name: `${name}, as the name of a parameter of a test with a long name`,
    file: GO_TEST,
    lines: [PKG, '', `func ${LONG_TEST_NAME}(t *testing.T, ${value} string) {}`],
    line: 3,
    severity,
  })),
  {
    name: 'a parameter name, with the word token in a comment above',
    lines: [PKG, '', '// token', `func connect(${mixedCase} string) {}`],
    line: 4,
  },
  {
    name: 'a parameter type',
    lines: [PKG, '', `func connect(token ${mixedCase}) {}`],
    line: 3,
  },
  {
    name: 'a parameter on its own line',
    lines: [PKG, '', 'func connect(', '\ttoken string,', `\t${mixedCase} int,`, ') {}'],
    line: 5,
  },
  {
    name: 'a receiver name',
    lines: [PKG, '', '// token', `func (${mixedCase} *Store) Get() {}`],
    line: 4,
  },
  {
    name: 'a result type',
    lines: [PKG, '', `func connect() (token ${mixedCase}) { return }`],
    line: 3,
  },
  {
    name: 'a type parameter',
    lines: [PKG, '', '// token', `func connect[${mixedCase} any](v int) {}`],
    line: 4,
  },
  {
    name: 'a parameter of a function literal',
    lines: [PKG, '', `var token = func(${mixedCase} string) {}`],
    line: 3,
  },
];

const VALUE_IS_IN_THE_FUNCTION: Position[] = [
  {
    name: 'a body on the func line',
    lines: [PKG, '', `func connect() string { token := "${mixedCase}"; return token }`],
    line: 3,
  },
  {
    name: 'a comment after the func',
    lines: [PKG, '', `func connect() { // token ${mixedCase}`, '}'],
    line: 3,
  },
  {
    name: 'a string in the body',
    lines: [PKG, '', 'func connect() string {', `\ttoken := "${mixedCase}"`, '\treturn token', '}'],
    line: 4,
  },
  {
    name: 'a string in the body, laid out as a Go name',
    lines: [PKG, '', 'func connect() string {', `\ttoken := "${camelGroups}"`, '\treturn token', '}'],
    line: 4,
  },
  {
    name: 'a raw string in the body',
    lines: [PKG, '', 'func connect() string {', `\ttoken := \`${mixedCase}\``, '\treturn token', '}'],
    line: 4,
  },
  {
    name: 'a string in the body of a test in a _test.go file',
    file: GO_TEST,
    lines: [PKG, '', 'func TestConnect(t *testing.T) {', `\ttoken := "${mixedCase}"`, '\trun(t, token)', '}'],
    line: 4,
  },
  {
    name: 'a struct field',
    lines: [PKG, '', 'var c = Client{', `\tToken: "${mixedCase}",`, '}'],
    line: 4,
  },
  {
    name: 'a GitHub token in the body of a test in a _test.go file',
    file: GO_TEST,
    lines: [PKG, '', 'func TestConnect(t *testing.T) {', `\ttoken := "${githubToken}"`, '\trun(t, token)', '}'],
    line: 4,
    severity: 'critical',
  },
];

const TEXT_READS_LIKE_A_FUNC: Position[] = [
  {
    name: 'a string value that begins with func',
    lines: [PKG, '', `const token = "func ${mixedCase}() {}"`],
    line: 3,
  },
  {
    name: 'a string value that begins with func Test',
    lines: [PKG, '', `const token = "func TestToken_${mixedCase}(t *testing.T) {}"`],
    line: 3,
  },
  {
    name: 'a func line inside a raw string',
    lines: [PKG, '', 'const token = `', `func ${mixedCase}() {}`, '`'],
    line: 4,
  },
  {
    name: 'a func line in a comment',
    lines: [PKG, '', '// token', `// func ${mixedCase}() {}`],
    line: 4,
  },
  {
    name: 'a func line in a block comment',
    lines: [PKG, '', '/* token', `func ${mixedCase}() {}`, '*/'],
    line: 4,
  },
  {
    name: 'a value that is also the name of a function declared below it',
    lines: [PKG, '', `const token = "${camelGroups}"`, '', `func ${camelGroups}() {}`],
    line: 3,
  },
  {
    name: 'a value made of words, laid out as a function name',
    lines: [PKG, '', 'const token = "OpenTheGardenGateAndCountEveryBlueLantern"'],
    line: 3,
  },
];

const OTHER_FILES: Position[] = [
  {
    name: 'a JavaScript file with a function declaration',
    file: 'client.js',
    lines: ['// token', `function ${mixedCase}() {}`],
    line: 2,
  },
  {
    name: 'a JavaScript file with a func line in a comment',
    file: 'client.js',
    lines: ['// token', `// func ${mixedCase}() {}`],
    line: 2,
  },
  {
    name: 'a TypeScript file with a function declaration',
    file: 'client.ts',
    lines: ['// token', `export function ${mixedCase}(): void {}`],
    line: 2,
  },
  {
    name: 'a Rust file with a function declaration',
    file: 'client.rs',
    lines: ['// token', `fn ${mixedCase}() {}`],
    line: 2,
  },
  {
    name: 'a YAML file',
    file: 'config.yaml',
    lines: ['token: |', `  func ${mixedCase}() {}`],
    line: 2,
  },
  {
    name: 'a Markdown file',
    file: 'notes.md',
    lines: ['# Token', '', `func ${mixedCase}() {}`],
    line: 3,
  },
];

const BLOCKS: Array<[string, Position[]]> = [
  ['the value is the declared name', VALUE_IS_THE_NAME],
  ['the value is a parameter', VALUE_IS_A_PARAMETER],
  ['the value is elsewhere in the function', VALUE_IS_IN_THE_FUNCTION],
  ['the value sits in text that reads like a func', TEXT_READS_LIKE_A_FUNC],
  ['the declaration is in another file', OTHER_FILES],
];

describe(`AST-CRED-003 reports a credential on or beside a Go declaration (seed ${SEED})`, () => {
  for (const [block, positions] of BLOCKS) {
    describe(block, () => {
      for (const { name, file = GO, lines, line, severity = 'high' } of positions) {
        it(`${name}: ${severity}`, async () => {
          expect(await reported(file, lines)).toEqual([{ severity, file, line }]);
        }, 120_000);
      }
    });
  }

  // The finding names one line of the file. The line is left open here: the
  // test name above the value is long enough to be the one it names.
  describe('a test with a long name stands above the value', () => {
    const longTest = 'func TestVerifyOIDCTokenAcceptsATokenFromTheConfiguredIssuer(t *testing.T) {';

    it('a value in the body of that test: high', async () => {
      const found = await reported(GO_TEST, [
        PKG, '', longTest, `\ttoken := "${mixedCase}"`, '\trun(t, token)', '}',
      ]);
      expect(found.map(f => f.severity)).toEqual(['high']);
    }, 120_000);

    it('a value in a comment on the same line: high', async () => {
      const found = await reported(GO_TEST, [PKG, '', `${longTest} // token ${mixedCase}`, '}']);
      expect(found.map(f => f.severity)).toEqual(['high']);
    }, 120_000);

    it('a value as the name of the next function: high', async () => {
      const found = await reported(GO_TEST, [
        PKG, '', longTest, '}', '', '// token', `func ${mixedCase}() {}`,
      ]);
      expect(found.map(f => f.severity)).toEqual(['high']);
    }, 120_000);

    it('a value below three such tests: high', async () => {
      const found = await reported(GO_TEST, [
        PKG,
        '',
        longTest,
        '}',
        '',
        'func TestVerifyOIDCTokenRejectsATokenFromAnotherIssuerOfTheSameHost(t *testing.T) {',
        '}',
        '',
        'func TestVerifyOIDCTokenRejectsATokenWhoseAudienceIsNotTheRegistry(t *testing.T) {',
        '}',
        '',
        `const token = "${mixedCase}"`,
      ]);
      expect(found.map(f => f.severity)).toEqual(['high']);
    }, 120_000);
  });
});
