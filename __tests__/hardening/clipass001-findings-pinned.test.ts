/**
 * What CLIPASS-001 reports today for a credential argument that stands in code
 * with a comment, or text shaped like one, on or around its line.
 *
 * CLIPASS-001 reads each line of a JS or TS file as written. Before the check
 * reads comments any differently (#1263), every case here holds one finding at
 * the severity it has today, so that change is measured against them. In each
 * case the credential argument is code: the comment stands beside it, above
 * it, or only appears to, because the text sits in a string, a template or a
 * regular expression, or because the comment has already ended.
 *
 * They are written to stay as they are when the check reads comments
 * differently. A case asserts the cited line except where its name says the
 * file is reported: there the line cited depends on what is read as a comment
 * or on how lines are counted.
 *
 * No flag, setting or ignore file of the person running the scan is involved.
 * No value here is a credential: every argument is a variable name.
 */
import { describe, it, expect } from 'vitest';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { HardeningScanner, JS_FAMILY_EXTENSIONS } from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';

const BACKTICK = '`';
/** `${name}`, written so that this file holds no placeholder of its own. */
const sub = (name: string): string => ['$', '{', name, '}'].join('');

const PASSWORD_CALL = "execFile('vault', ['unlock', '--password', pw]);";
const TOKEN_CALL = "execFile('vault', ['sync', '--token', t]);";

async function clipassOn(file: string, content: string) {
  const dir = tempDir('hma-clipass001-pins-');
  writeFileSync(path.join(dir, 'package.json'), '{"name":"p","version":"1.0.0"}\n');
  mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
  writeFileSync(path.join(dir, file), content);

  const result = await new HardeningScanner().scan({ targetDir: dir, autoFix: false });
  // Nothing was set aside by the person running the scan.
  expect(result.outOfScope).toBeUndefined();
  expect(result.suppressed).toBeUndefined();
  return result.findings.filter((f) => f.checkId === 'CLIPASS-001' && !f.passed);
}

/** One CLIPASS-001 finding, high, on `file`; on `line` when one is given. */
async function expectHigh(content: string, line?: number, file = 'bin/vault.mjs'): Promise<void> {
  const found = await clipassOn(file, content);
  expect(found.map((f) => [f.severity, f.file])).toEqual([['high', file]]);
  if (line !== undefined) {
    expect(found[0].line).toBe(line);
    expect(content.split('\n')[line - 1]).toMatch(/--(password|token)/);
  }
}

const text = (...lines: string[]): string => lines.join('\n') + '\n';

type Case = [name: string, lines: string[], line: number];

describe('CLIPASS-001 on a credential argument in code, as reported today', () => {
  describe('a comment on the line of the call', () => {
    it.each<Case>([
      ['a line comment after the call', [`${PASSWORD_CALL} // unlock before the sync`], 1],
      ['a line comment after the call that quotes the argument', [`${PASSWORD_CALL} // '--password' was read from the prompt`], 1],
      ['a block comment before the call', [`/* unlock */ ${PASSWORD_CALL}`], 1],
      ['a block comment before the call that quotes the argument', [`/* '--token' comes from the keychain */ ${TOKEN_CALL}`], 1],
      ['a block comment before the call that holds //', [`/* see https://vault.invalid/docs */ ${TOKEN_CALL}`], 1],
      ['a block comment inside the argument list', ["execFile('vault', ['unlock', /* the flag */ '--password', pw]);"], 1],
      ['a block comment that ends on the line of the call', ['/* unlock the vault', `   before the sync */ ${TOKEN_CALL}`], 2],
      ['a documentation block that ends on the line of the call', ['/**', ' * Unlocks the vault.', ` */ ${PASSWORD_CALL}`], 3],
      ['a block comment before the call and a line comment after it', [`/* unlock */ ${PASSWORD_CALL} // then sync`], 1],
    ])('%s: high on the line of the call', async (_name, lines, line) => {
      await expectHigh(text(...lines), line);
    });
  });

  describe('a comment on the lines around the call', () => {
    it.each<Case>([
      ['a line comment above that quotes the argument', ["// `vault unlock '--password'` reads the value from the prompt", PASSWORD_CALL], 2],
      ['line comments between the call and the argument', ["execFile('vault', [", '  // the flag', '  // and then its value', "  '--password', pw,", ']);'], 4],
      ['a block comment between the call and the argument', ["spawn('vault', [", '  /*', '   * the flag, then its value', '   */', "  '--token', t,", ']);'], 5],
      ['a line comment above that holds /*', ['// sync every file under src/*', TOKEN_CALL], 2],
      ['a line comment above that holds /* and a block comment below the call', ['// sync every file under src/*', TOKEN_CALL, '/* done */'], 2],
      ['a line comment above that holds an apostrophe', ["// don't prompt again", PASSWORD_CALL], 2],
      ['a line comment above that holds a backtick', [`// the ${BACKTICK}vault client`, PASSWORD_CALL], 2],
      ['a line comment above that ends with a backslash', ['// kept under C:\\vault\\', PASSWORD_CALL], 2],
      ['a block comment above that holds an apostrophe', ["/* don't prompt again */", PASSWORD_CALL], 2],
      ['a block comment above that holds a double quote', ['/* the "vault client */', PASSWORD_CALL], 2],
      ['a block comment above that holds a backtick', [`/* the ${BACKTICK}vault client */`, PASSWORD_CALL], 2],
      ['a block comment above that holds a second /*', ['/* sync /* every file */', TOKEN_CALL], 2],
      ['a line comment below that holds */', [TOKEN_CALL, '// */ done'], 1],
    ])('%s: high on the line of the argument', async (_name, lines, line) => {
      await expectHigh(text(...lines), line);
    });

    it.each<Case>([
      ['a line comment', ['// run the vault client with the stored value', "child(['unlock', '--password', pw]);"], 2],
      ['a block comment', ['/* spawn the vault client */', "child(['sync', '--token', t]);"], 2],
      ['a comment after the argument', ["child(['unlock', '--password', pw]); // exec of the vault client"], 1],
    ])('the call is named only in %s: high on the line of the argument', async (_name, lines, line) => {
      await expectHigh(text(...lines), line);
    });

    it.each<[string, string[]]>([
      ['a line comment above that quotes the argument and names a call', ["// run `vault delete '--password'` to see the usage line", PASSWORD_CALL]],
      ['a block comment above that quotes the argument and names a call', ["/* exec of `vault delete '--token'` prints the usage line */", TOKEN_CALL]],
    ])('%s: the file is reported at high', async (_name, lines) => {
      await expectHigh(text(...lines));
    });
  });

  describe('text that is not a comment', () => {
    it.each<Case>([
      ['a single-quoted string that holds //', ["spawn('curl', ['https://vault.invalid/v1/sync', '--token', t]);"], 1],
      ['a double-quoted string that holds //', ['spawn("curl", ["https://vault.invalid/v1/sync", "--token", t]);'], 1],
      ['a string that holds an escaped quote and then //', ["spawn('vault', ['--note', 'it\\'s // done', '--token', t]);"], 1],
      ['a template that holds //', [`execSync(${BACKTICK}curl -s https://${sub('host')}/v1/sync --token ${sub('t')}${BACKTICK});`], 1],
      ['a template inside a template that holds //', [`execSync(${BACKTICK}curl -s ${sub(`${BACKTICK}https://${sub('host')}${BACKTICK}`)}/v1/sync --token ${sub('t')}${BACKTICK});`], 1],
      ['a regular expression that holds //', ["url.split(/\\//).forEach((part) => execFile('vault', ['sync', part, '--token', t]));"], 1],
      ['a string on the line that holds /*', ["execFile('vault', ['sync', 'src/**/*.ts', '--token', t]);"], 1],
      ['a string above that holds /*', ["const files = glob.sync('src/*');", "execFile('vault', ['sync', ...files, '--token', t]);"], 2],
      ['a string above that holds /**', ["const files = glob.sync('src/**/*.ts');", "execFile('vault', ['sync', ...files, '--token', t]);"], 2],
      ['a template above that holds /*', [`const files = glob.sync(${BACKTICK}${sub('dir')}/*${BACKTICK});`, "execFile('vault', ['sync', ...files, '--token', t]);"], 2],
      ['a regular expression above that holds /*', ["const trimmed = dir.replace(/\\/*$/, '');", "execFile('vault', ['sync', trimmed, '--token', t]);"], 2],
      ['a string above that holds */ after a block comment', ['/* sync */', "const end = '*/';", TOKEN_CALL], 3],
      ['a line that begins with * in an expression', ['const total = count', "  * Number(execFileSync('meter', ['read', '--token', t]));"], 2],
      ['a line that begins with # in a class', ['class Vault {', "  #unlock(pw) { return execFileSync('vault', ['unlock', '--password', pw]); }", '}'], 2],
      ['a template line below a line that begins with #', [`spawnSync('sh', ['-c', ${BACKTICK}`, '  # unlock, then sync', `  vault unlock --password "${sub('pw')}" && vault sync`, `${BACKTICK}]);`], 3],
      ['a template line below a line that begins with //', [`spawnSync('node', ['-e', ${BACKTICK}`, '// unlock, then sync', "require('./vault').unlock('--password', process.argv[1]);", `${BACKTICK}, pw]);`], 3],
      ['a template line below a line that holds /*', [`spawnSync('sh', ['-c', ${BACKTICK}`, '  ls src/*', `  vault sync --token "${sub('t')}"`, `${BACKTICK}]);`], 3],
    ])('%s: high on the line of the argument', async (_name, lines, line) => {
      await expectHigh(text(...lines), line);
    });
  });

  describe('where a line comment ends', () => {
    it.each<[string, string]>([
      ['a carriage return alone', '\r'],
      ['a line separator, U+2028', '\u2028'],
      ['a paragraph separator, U+2029', '\u2029'],
    ])('the call follows a line comment ended by %s: the file is reported at high', async (_name, end) => {
      await expectHigh(`// unlock before the sync${end}${PASSWORD_CALL}\n`);
    });

    it('the call follows a line comment ended by a carriage return and a line feed: high on the line of the call', async () => {
      await expectHigh(['// unlock before the sync', PASSWORD_CALL, ''].join('\r\n'), 2);
    });

    it('a line comment follows the call in a file of carriage return and line feed endings: high on the line of the call', async () => {
      await expectHigh(['const vault = open();', `${PASSWORD_CALL} // unlock before the sync`, ''].join('\r\n'), 2);
    });
  });

  describe('a word in a comment', () => {
    it.each([
      'nosec',
      'hma-ignore CLIPASS-001',
      'hackmyagent-disable-line CLIPASS-001',
      'eslint-disable-line',
      'example only, not a real call',
      'test fixture',
      'safe: the value comes from the keychain',
      'TODO: read it from stdin',
    ])('a line comment "%s" after the call: high on the line of the call', async (word) => {
      await expectHigh(text(`${PASSWORD_CALL} // ${word}`), 1);
    });

    it.each([
      '// hma-ignore-next-line CLIPASS-001',
      '// hackmyagent-disable-next-line',
      '// eslint-disable-next-line',
      '// @ts-ignore',
      '/* istanbul ignore next */',
      '// example only, not a real call',
      '/* hma-ignore-start */',
    ])('"%s" on the line above the call: high on the line of the call', async (above) => {
      await expectHigh(text(above, TOKEN_CALL), 2);
    });
  });

  describe('the kind of file', () => {
    it.each([...JS_FAMILY_EXTENSIONS])('a %s file with a line comment after the call is high on the line of the call', async (ext) => {
      await expectHigh(text('// the vault client', `${PASSWORD_CALL} // unlock before the sync`), 2, `src/vault${ext}`);
    });

    it.each([...JS_FAMILY_EXTENSIONS])('a %s file with a block comment before the call is high on the line of the call', async (ext) => {
      await expectHigh(text(`/* sync */ ${TOKEN_CALL}`), 1, `src/vault${ext}`);
    });
  });
});
