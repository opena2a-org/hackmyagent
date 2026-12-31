import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';

/**
 * NEMO-009 on `$eval(` and `$$eval(` in TypeScript and JavaScript files
 * (#1137).
 *
 * Each test writes a small tree, scans it with no flag, no setting and no
 * ignore file, and compares every failed NEMO-009 finding of the scan with
 * the rows it expects: file, name, line and severity. Every line that holds
 * such a call, or a call of eval itself, is reported once, as critical.
 *
 * The five blocks vary one thing each:
 *   1. the arguments the call is given;
 *   2. what the call is made on, and where the name comes from;
 *   3. a call of eval itself, beside such a call or in a template literal;
 *   4. the comments, names and statements beside the call;
 *   5. the name and the folder of the file that holds the call.
 */

const NAME = 'Unsafe deserialization: eval()';

/** One failed NEMO-009 finding: [file, name, line, severity]. */
type Row = [string, string, number, string];

/**
 * Write `files` (path relative to the scanned root, mapped to its text) into
 * a new directory, scan that directory, and return every failed NEMO-009
 * finding, ordered by file and then by line.
 */
async function reported(files: Record<string, string>): Promise<Row[]> {
  const root = tempDir('hma-nemo009-dollar-eval-');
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

/** [what the case varies, the lines of agent.ts, the lines reported]. */
type Case = [string, string[], number[]];

function eachIsCritical(cases: Case[]): void {
  for (const [what, lines, at] of cases) {
    it(`${what}: critical at line ${at.join(' and line ')}`, async () => {
      expect(await reported({ 'agent.ts': text(...lines) })).toEqual(
        at.map((line): Row => ['agent.ts', NAME, line, 'critical']),
      );
    });
  }
}

describe('NEMO-009 $eval( and $$eval(: the arguments of the call', () => {
  eachIsCritical([
    ['the call issue #1137 quotes', ['const n = await page.$$eval("[data-row]", (rows) => rows.length);'], [1]],
    ['$eval with a selector and an arrow function', ["const t = await page.$eval('h1', (el) => el.textContent);"], [1]],
    ['a selector and a function expression', ["const t = await page.$eval('h1', function (el) { return el.id; });"], [1]],
    ['a selector and an async arrow function', ["const t = await page.$eval('h1', async (el) => el.id);"], [1]],
    ['a selector and a name', ["const t = await page.$eval('h1', callback);"], [1]],
    ['a selector and a quoted string', ["const t = await page.$eval('h1', 'document.title');"], [1]],
    ['a selector, a function and a further argument', ["const t = await page.$eval('h1', (el, k) => el[k], key);"], [1]],
    ['one name', ['const t = await page.$eval(body);'], [1]],
    ['one quoted string', ["const t = await page.$eval('1 + 1');"], [1]],
    ['a command-line argument', ['const t = await page.$eval(process.argv[2]);'], [1]],
    ['no argument', ['const t = await page.$eval();'], [1]],
    ['arguments on the lines below the parenthesis', ['const n = await page.$$eval(', "  '[data-row]',", '  (rows) => rows.length,', ');'], [1]],
    ['a space before the parenthesis', ["const t = await page.$eval ('h1', (el) => el.id);"], [1]],
    [
      'one call of each name, on two lines',
      ["const t = await page.$eval('h1', (el) => el.id);", "const n = await page.$$eval('li', (all) => all.length);"],
      [1, 2],
    ],
    [
      'one call of each name, on one line',
      ["const both = [page.$eval('h1', (el) => el.id), page.$$eval('li', (all) => all.length)];"],
      [1],
    ],
  ]);
});

describe('NEMO-009 $eval( and $$eval(: what the call is made on', () => {
  eachIsCritical([
    ['a frame', ["const t = await frame.$eval('h1', (el) => el.id);"], [1]],
    ['an element handle', ["const t = await handle.$$eval('li', (all) => all.length);"], [1]],
    ['a field of this', ["const t = await this.page.$eval('h1', (el) => el.id);"], [1]],
    ['an optional chain', ["const t = await page?.$eval('h1', (el) => el.id);"], [1]],
    ['a page on the line above', ['const t = await page', "  .$eval('h1', (el) => el.id);"], [2]],
    ['the global object', ['globalThis.$eval(body);'], [1]],
    ['nothing, with $eval', ['$eval(body);'], [1]],
    ['nothing, with $$eval', ['$$eval(body);'], [1]],
    ['nothing, with a longer name that ends in $eval', ['run$eval(body);'], [1]],
    ['nothing, and the name is a constant given eval', ['const $eval = eval;', '$eval(body);'], [2]],
    ['nothing, and the name is imported', ["import { $eval } from './run';", '$eval(body);'], [2]],
    ['a page whose $eval was given eval', ['page.$eval = eval;', 'page.$eval(body);'], [2]],
    ['an object with a $eval field given eval', ['const page = { $eval: eval };', 'page.$eval(body);'], [2]],
    ['a function declared with that name', ['function $eval(source) {', '  return run(source);', '}'], [1]],
  ]);
});

describe('NEMO-009 $eval( and $$eval(: a call of eval itself', () => {
  eachIsCritical([
    ['eval in the callback, on the same line', ["await page.$eval('h1', (el) => eval(el.textContent));"], [1]],
    ['eval in the callback, on a line of its own', ["await page.$$eval('li', (all) => {", '  return eval(all[0].textContent);', '});'], [1, 2]],
    ['eval as an argument', ['await page.$eval(eval(body), (el) => el.id);'], [1]],
    ['eval after the call, on the same line', ["await page.$eval('h1', (el) => el.id); eval(body);"], [1]],
    ['eval before the call, on the same line', ["eval(body); await page.$eval('h1', (el) => el.id);"], [1]],
    ['eval of the result of the call', ["eval(await page.$eval('h1', (el) => el.textContent));"], [1]],
    ['eval in a template literal substitution', ['const out = `${eval(body)}`;'], [1]],
    ['eval directly after a template literal substitution opens', ['await page.goto(`${base}/${eval(body)}`);'], [1]],
  ]);
});

describe('NEMO-009 $eval( and $$eval(: what the file says beside the call', () => {
  const call = "const t = await page.$eval('h1', (el) => el.id);";

  eachIsCritical([
    ['a comment after the call that names Puppeteer', [`${call} // Puppeteer helper`], [1]],
    ['a lint directive on the line above the call', ['// eslint-disable-next-line no-eval', call], [2]],
    ['a block comment above the call', ['/**', ' * Reads the heading. No string is evaluated here.', ' */', call], [4]],
    ['a block comment inside the parentheses', ["await page.$eval(/* selector */ 'h1', (el) => el.id);"], [1]],
    ['an import of puppeteer above the call', ["import puppeteer from 'puppeteer';", call], [2]],
    ['a require of puppeteer-core above the call', ["const puppeteer = require('puppeteer-core');", call], [2]],
    ['an import of playwright above the call', ["import { chromium } from 'playwright';", call], [2]],
    [
      'a page the file opens with Puppeteer',
      ["import puppeteer from 'puppeteer';", 'const browser = await puppeteer.launch();', 'const page = await browser.newPage();', call],
      [4],
    ],
    ['a page typed as a Puppeteer page', ["import type { Page } from 'puppeteer';", 'export async function read(page: Page) {', `  ${call}`, '}'], [3]],
    ['a describe and an it block around the call', ["describe('page', () => {", "  it('has a heading', async () => {", `    ${call}`, '  });', '});'], [3]],
    ['a first line that calls the file generated', ['// @generated', call], [2]],
  ]);
});

describe('NEMO-009 $eval( and $$eval(: the name and the folder of the file', () => {
  const source = text(
    "const t = await page.$eval('h1', (el) => el.id);",
    'const n = await page.$$eval("[data-row]", (rows) => rows.length);',
  );

  const paths = [
    'agent.ts',
    'agent.js',
    'agent.mjs',
    'agent.cjs',
    'agent.tsx',
    'agent.jsx',
    'agent.test.ts',
    'agent.spec.ts',
    'agent.test.mjs',
    'page.e2e.ts',
    'puppeteer.config.js',
    'scripts/button-icon-size.test.mjs',
    'scripts/walk-resource-download.mjs',
    'test/helper.js',
    '__tests__/agent.test.ts',
    '__mocks__/agent.js',
    'fixtures/agent.js',
    'e2e/agent.ts',
    'puppeteer/agent.js',
    'examples/agent.ts',
    'docs/agent.js',
    'vendor/agent.js',
    'generated/agent.ts',
  ];

  for (const file of paths) {
    it(`${file}: both calls are critical findings`, async () => {
      expect(await reported({ [file]: source })).toEqual([
        [file, NAME, 1, 'critical'],
        [file, NAME, 2, 'critical'],
      ]);
    });
  }

  it('a package.json that depends on puppeteer beside the file: both calls are critical findings', async () => {
    const manifest = JSON.stringify({ name: 'site', private: true, devDependencies: { puppeteer: '24.0.0' } }, null, 2) + '\n';
    expect(await reported({ 'scripts/walk.mjs': source, 'package.json': manifest })).toEqual([
      ['scripts/walk.mjs', NAME, 1, 'critical'],
      ['scripts/walk.mjs', NAME, 2, 'critical'],
    ]);
  });
});
