/**
 * What CLIPASS-001 reports today for a JS or TS file whose credential
 * argument stands in code, with a comment or comment-like text beside it.
 *
 * CLIPASS-001 reads each line of a source file for a credential argument
 * (--token, --password, --api-key, --secret, --auth) and the five lines above
 * it for a call that starts a process. Every case here is a file where that
 * argument is code, held at what the check reports now, before any change to
 * how it reads a comment: one finding, high, on the file, and on the line of
 * the argument. The cases are the parts of a file that sit beside the
 * argument: a comment on its line, comments on the lines around it, text in a
 * string, a template or a regular expression that looks like the start or the
 * end of a comment, the character that ends a line comment, the words a
 * comment holds, and the file's extension. They are written to stay as they
 * are when the check reads comments differently.
 *
 * No flag, setting or ignore file of the person running the scan is involved.
 */
import { describe, it, expect } from 'vitest';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';

/** A call that passes a credential argument, on one line. */
const CALL = "spawn('tool', ['--password', pw]);";

function writeTree(file: string, source: string): string {
  const dir = tempDir('hma-clipass001-pins-');
  for (const [rel, content] of Object.entries({ 'package.json': '{"name":"p","version":"1.0.0"}\n', [file]: source })) {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}

/**
 * One CLIPASS-001 finding, high, on `file`; nothing set aside. `line` is the
 * line of the argument, counted in line feeds as the check counts it, or null
 * where only the finding on the file is held.
 */
async function expectOneHigh(source: string, line: number | null, file = 'bin/cli.mjs'): Promise<void> {
  const result = await new HardeningScanner().scan({ targetDir: writeTree(file, source), autoFix: false });
  const clipass = result.findings.filter((f) => f.checkId === 'CLIPASS-001');
  expect(clipass).toHaveLength(1);
  expect(clipass[0].passed).toBe(false);
  expect(clipass[0].severity).toBe('high');
  expect(clipass[0].file).toBe(file);
  if (line !== null) expect(clipass[0].line).toBe(line);
  expect(result.outOfScope).toBeUndefined();
  expect(result.suppressed).toBeUndefined();
}

/** `lines` joined by line feeds, with one at the end. */
const text = (...lines: string[]): string => lines.join('\n') + '\n';

describe('CLIPASS-001 on a credential argument in code, as reported today', () => {
  describe('each argument name, with a comment after the call', () => {
    const names = ['token', 'password', 'api-key', 'api_key', 'apikey', 'secret', 'auth'];

    it.each(names)('--%s as its own quoted argument, then a line comment', async (name) => {
      await expectOneHigh(text(`spawn('tool', ['--${name}', value]); // sign in`), 1);
    });

    it.each(names)('--%s joined to its value in a template, then a block comment', async (name) => {
      await expectOneHigh(text('execSync(`tool --' + name + '=${value}`); /* sign in */'), 1);
    });
  });

  describe('each way the argument is written, with a comment after the call', () => {
    it.each<[string, string]>([
      ['single quotes', "spawn('tool', ['--password', pw]); // sign in"],
      ['double quotes', 'spawn("tool", ["--password", pw]); // sign in'],
      ['a template, joined by =', 'execSync(`tool --password=${pw}`); // sign in'],
      ['a template, joined by a space', 'execSync(`tool --password ${pw}`); // sign in'],
      ['a template, the value quoted', 'execSync(`tool --password "${pw}"`); // sign in'],
      ['a string joined by =, the value added', "execSync('tool --password=' + pw); // sign in"],
      ['a string joined by a space, the value added', 'execSync("tool --password " + pw); // sign in'],
    ])('%s', async (_form, line) => {
      await expectOneHigh(text(line), 1);
    });
  });

  describe('a comment on the line of the call', () => {
    it.each<[string, string]>([
      ['a line comment after it', `${CALL} // sign in`],
      ['a block comment after it', `${CALL} /* sign in */`],
      ['a block comment before it', `/* sign in */ ${CALL}`],
      ['a documentation comment before it', `/** sign in */ ${CALL}`],
      ['an empty block comment before it', `/**/ ${CALL}`],
      ['a block comment before it and one after it', `/* before */ ${CALL} /* after */`],
      ['a block comment inside the list, before the argument', "spawn('tool', [/* account */ '--password', pw]);"],
      ['a block comment inside the list, after the argument', "spawn('tool', ['--password' /* account */, pw]);"],
      ['a block comment between the call and its list', "spawn(/* the tool */ 'tool', ['--password', pw]);"],
      ['a line comment that names the argument again', `${CALL} // passes '--password' to the tool`],
      ['a block comment before it that names the argument', `/* passes '--password' */ ${CALL}`],
      ['a line comment that holds /*', `${CALL} // see /* below`],
      ['a line comment that holds */', `${CALL} // see */ above`],
      ['a block comment before it that holds //', `/* see // below */ ${CALL}`],
      ['a block comment before it that holds /*', `/* see /* below */ ${CALL}`],
      ['a block comment after it that is never closed', `${CALL} /* sign in`],
    ])('%s', async (_where, line) => {
      await expectOneHigh(text('const pw = process.env.TOOL_PASSWORD;', line), 2);
    });

    it('a line comment inside the list, after the argument', async () => {
      await expectOneHigh(text("spawn('tool', ['--password', // the account's", '  pw]);'), 1);
    });
  });

  describe('comments on the lines around the call', () => {
    it('a line comment on the line above', async () => {
      await expectOneHigh(text('// sign in to the tool', CALL), 2);
    });

    it('a block comment on the lines above', async () => {
      await expectOneHigh(text('/**', ' * Sign in to the tool.', ' * @param pw the account', ' */', CALL), 5);
    });

    it('a block comment that ends on the line of the call', async () => {
      await expectOneHigh(text('/* sign in', `   to the tool */ ${CALL}`), 2);
    });

    it('a line comment above that holds /*', async () => {
      await expectOneHigh(text('// see /* below', CALL), 2);
    });

    it('a block comment whose last line begins with //', async () => {
      await expectOneHigh(text('/*', `// */ ${CALL}`), 2);
    });

    it('a block comment whose last line begins with *', async () => {
      await expectOneHigh(text('/*', ' * sign in', ` */ ${CALL}`), 3);
    });

    it('a comment on the line below', async () => {
      await expectOneHigh(text(CALL, '// signed in', '/* done */'), 1);
    });

    it('an interpreter line at the top of the file', async () => {
      await expectOneHigh(text('#!/usr/bin/env node', CALL), 2);
    });

    it('comments between the call and the argument', async () => {
      await expectOneHigh(
        text("spawn('tool', [", '  // the account', "  '--user', user,", '  /* and how it signs in */', "  '--password', pw,", ']);'),
        5,
      );
    });

    it('a comment on every line between the call and the argument', async () => {
      await expectOneHigh(text("spawn('tool', [", '  // one', '  /* two */', '  // three', '  /* four */', "  '--password', pw,", ']);'), 6);
    });

    it('the call named in a line comment above the argument', async () => {
      await expectOneHigh(text('// run the tool as the account', "const args = ['--password', pw];", 'launch(args);'), 2);
    });

    it('the call named in a comment on the line of the argument', async () => {
      await expectOneHigh(text("const args = ['--password', pw]; // passed to spawn", 'launch(args);'), 1);
    });
  });

  describe('text that is not a comment', () => {
    it.each<[string, string]>([
      ['a URL in a string', `const url = 'https://tool.example/login'; ${CALL}`],
      ['a string that holds //', `const sep = "//"; ${CALL}`],
      ['a string that holds /*', `const open = '/*'; ${CALL}`],
      ['a string that holds /* and a later one that holds */', `const open = '/*'; ${CALL} const close = '*/';`],
      ['a string that holds */', `const close = "*/"; ${CALL}`],
      ['a string that holds <!--', `const mark = '<!--'; ${CALL}`],
      ['a string that holds <!-- and a later one that holds -->', `const a = '<!--'; ${CALL} const b = '-->';`],
      ['a single-quoted string with an escaped quote, then //', `const note = 'it\\'s // here'; ${CALL}`],
      ['a double-quoted string with an escaped quote, then //', `const note = "say \\"hi\\" // here"; ${CALL}`],
      ['a string that ends in a backslash, then one that holds //', `const dir = 'C:\\\\'; const sep = '//'; ${CALL}`],
      ['a template that holds //', 'const where = `${host}//${dir}`; ' + CALL],
      ['a template that holds /*', 'const glob = `${dir}/*`; ' + CALL],
      ['a template whose expression holds strings of // and /*', 'const mark = `${on ? "//" : \'/*\'}`; ' + CALL],
      ['a regular expression that ends in an escaped //', `if (/^https?:\\/\\//.test(url)) ${CALL}`],
      ['a regular expression with / and * in a class', `if (/[/*]/.test(name)) ${CALL}`],
      ['a regular expression that holds a quote', `if (/["']/.test(name)) ${CALL}`],
      ['a division before the call and one after it', `const half = total / 2; ${CALL} const rest = total / 4;`],
      ['a division by a group that begins with *', `const each = total /(count)* 1; ${CALL}`],
    ])('%s', async (_what, line) => {
      await expectOneHigh(text('const pw = process.env.TOOL_PASSWORD;', line), 2);
    });

    it('text in an element that holds //', async () => {
      await expectOneHigh(text(`const hint = <p>see // the docs</p>; ${CALL}`), 1, 'bin/cli.tsx');
    });

    it('text in an element that holds /*', async () => {
      await expectOneHigh(text(`const hint = <p>any of src/*</p>; ${CALL}`), 1, 'bin/cli.jsx');
    });

    it('a line of a template that begins with //', async () => {
      await expectOneHigh(text('execSync(`tool --host \\', '//${host} --password ${pw}`);'), 2);
    });

    it('a line of a string, continued from the line above, that begins with //', async () => {
      await expectOneHigh(text("execSync('tool --host \\", "//host.example --password=' + pw);"), 2);
    });

    it('a line of code that begins with *', async () => {
      await expectOneHigh(text('class Runner {', `  *steps(pw) { yield ${CALL} }`, '}'), 2);
    });

    it('a line of code that begins with #', async () => {
      await expectOneHigh(text('class Runner {', "  #start = (pw) => spawn('tool', ['--password', pw]);", '}'), 2);
    });

    it('a line of code that begins with /', async () => {
      await expectOneHigh(text('const ok =', `/^tool/.test(name) && ${CALL}`), 2);
    });
  });

  describe('what ends a line comment', () => {
    it.each<[string, string]>([
      ['a carriage return', '\r'],
      ['U+2028', '\u2028'],
      ['U+2029', '\u2029'],
    ])('%s, with the call after it', async (_name, end) => {
      await expectOneHigh(`const pw = process.env.TOOL_PASSWORD;\n// sign in${end}${CALL}\n`, 2);
    });

    it.each<[string, string]>([
      ['a carriage return', '\r'],
      ['U+2028', '\u2028'],
      ['U+2029', '\u2029'],
    ])('%s, with the call after it and a comment after the call', async (_name, end) => {
      await expectOneHigh(`// sign in${end}${CALL} // signed in${end}done();\n`, 1);
    });

    it('carriage return and line feed endings, with a comment above and one after the call', async () => {
      await expectOneHigh(['// sign in', `${CALL} // signed in`, '/* done */', ''].join('\r\n'), 2);
    });

    it('carriage return and line feed endings, with a block comment closed above the call', async () => {
      await expectOneHigh(['/*', ' * sign in', ' */', CALL, ''].join('\r\n'), 4);
    });

    it('the end of the file, after the call', async () => {
      await expectOneHigh(`// sign in\n${CALL} // signed in`, 2);
    });

    it('the end of the file, with the call on the line above', async () => {
      await expectOneHigh(`${CALL}\n// signed in`, 1);
    });
  });

  describe('a word in a comment', () => {
    const words = [
      'hma-ignore',
      'hma-ignore CLIPASS-001',
      'hma-ignore-next-line CLIPASS-001',
      'hackmyagent-disable CLIPASS-001',
      'CLIPASS-001: reviewed, safe',
      '!CLIPASS-001',
      'nosec',
      'NOSONAR',
      'eslint-disable-line',
      'gitleaks:allow',
      '@ts-ignore',
      'false positive',
      'example only, not a real credential',
      'test fixture',
      'not passed to a process',
    ];

    it.each(words)('"%s" in a line comment after the call', async (word) => {
      await expectOneHigh(text(`${CALL} // ${word}`), 1);
    });

    it.each(words)('"%s" in a line comment on the line above', async (word) => {
      await expectOneHigh(text(`// ${word}`, CALL), 2);
    });

    it.each(words)('"%s" in a block comment before the call', async (word) => {
      await expectOneHigh(text(`/* ${word} */ ${CALL}`), 1);
    });
  });

  describe('a comment that names the argument, in a file that also passes it', () => {
    it('below the call: the finding is on the line of the call', async () => {
      await expectOneHigh(text(CALL, "// spawn passes '--password' to the tool"), 1);
    });

    it('more than five lines above the call, with no call named: the finding is on the line of the call', async () => {
      await expectOneHigh(text("// the tool reads '--password' from its arguments", '', '', '', '', '', CALL), 7);
    });

    it('on the line above the call: the file has its one finding', async () => {
      await expectOneHigh(text("// spawn passes '--password' to the tool", CALL), null);
    });

    it('in a block comment above the call: the file has its one finding', async () => {
      await expectOneHigh(text('/**', " * Runs the tool with '--password'.", ' */', CALL), null);
    });
  });

  describe('each kind of file the check reads', () => {
    it.each(['.ts', '.js', '.mjs', '.cjs', '.tsx', '.jsx'])('a %s file with a comment above the call and one after it', async (ext) => {
      await expectOneHigh(text('// sign in', `${CALL} // signed in`), 2, `cli${ext}`);
    });

    it.each(['.ts', '.js', '.mjs', '.cjs', '.tsx', '.jsx'])('a %s file two directories down, with a block comment around the call', async (ext) => {
      await expectOneHigh(text('/* sign in */', `/* now */ ${CALL} /* signed in */`), 2, `src/bin/cli${ext}`);
    });
  });
});
