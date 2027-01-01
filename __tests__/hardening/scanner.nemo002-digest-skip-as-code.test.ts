import { describe, it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { HardeningScanner, stringLiteralVerdict } from '../../src/hardening/scanner';
import type { SecurityFinding } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';

/**
 * NEMO-002: code that skips digest verification when the digest is falsy.
 *
 * The check tests each line of a JavaScript-family file against two patterns:
 *
 *   - the guard pattern: `if (` ... `digest &&`
 *   - the negation pattern: `if (!` ... `digest)`
 *
 * In every case here the pattern is written as code: the `if` statement runs.
 * What varies is what else the file holds around it: a string, a comment, a
 * template literal whose braces hold the statement, or more than 100,000
 * characters of string or comment earlier on the same line. Each case pins the
 * line and the severity of every NEMO-002 finding in its file, scanned with no
 * flag, no setting and no ignore file.
 *
 * Many cases put a quote, a backtick, a slash or a comment delimiter where it
 * is text or an operator, never the start of a string, a template literal, a
 * regular expression or a comment that holds the statement:
 *
 *   - the line starts inside a comment, a string or a template literal opened
 *     on a line above, and a second quote, backtick or pair of slashes of the
 *     same kind follows the statement;
 *   - a line above holds a backtick or a comment opener as text;
 *   - a slash on the line is a division, or the slashes are a regular
 *     expression that holds a quote;
 *   - the statement follows a division sign that starts its line;
 *   - a closing brace sits in a string or a comment inside template braces;
 *   - a carriage return or a Unicode line separator ends a line comment;
 *   - the statement is in the braces of a JSX element whose text or attribute
 *     holds a quote, a backtick or a slash;
 *   - the pattern's text follows the statement, in a comment, a string or a
 *     template literal.
 *
 * Read one line at a time, or with a quote or comment state carried from the
 * line above, each of these lines still holds the statement as code.
 */

/** A statement that only the guard pattern matches. */
const GUARD = 'if (artifact.digest && verify(artifact)) install(artifact);';
/** A statement that only the negation pattern matches. */
const NEGATION = 'if (!artifact.digest) install(artifact);';

/** More characters than fit in 100,000, with no word either pattern looks for. */
const OVER = 100_001;

interface Case {
  title: string;
  source: string;
  /** Every failed NEMO-002 finding in the file, as [line, severity]. */
  expected: Array<[number, string]>;
}

const src = (...lines: string[]): string => lines.join('\n') + '\n';

/**
 * The cases of `casesFor` whose statement follows a slash that divides or
 * starts a regular expression depending on what stands before it.
 */
const AFTER_SLASH = [
  'after-brace-regex.ts',
  'after-plus-regex.ts',
  'after-minus-regex.ts',
  'after-paren-from-above-regex.ts',
  'after-brace-division.ts',
  'after-eight-regexes.ts',
  'after-eight-regexes-quote.ts',
];

/** The cases that hold for either pattern, built once for each statement. */
function casesFor(dir: string, what: string, stmt: string): Record<string, Case> {
  const one: Array<[number, string]> = [[1, 'critical']];
  const two: Array<[number, string]> = [[2, 'critical']];
  const three: Array<[number, string]> = [[3, 'critical']];
  const four: Array<[number, string]> = [[4, 'critical']];
  const cases: Record<string, Case> = {
    // ---- The statement alone ----
    'plain.ts': { title: 'alone on its line', source: src(stmt), expected: one },
    'plain.js': { title: 'in a .js file', source: src(stmt), expected: one },
    'plain.mjs': { title: 'in a .mjs file', source: src(stmt), expected: one },
    'plain.cjs': { title: 'in a .cjs file', source: src(stmt), expected: one },
    'plain.tsx': { title: 'in a .tsx file', source: src(stmt), expected: one },
    'plain.jsx': { title: 'in a .jsx file', source: src(stmt), expected: one },
    'in-function.ts': {
      title: 'indented in a function body',
      source: src('export function run(artifact) {', `  ${stmt}`, '}'),
      expected: two,
    },

    // ---- After a string on the same line ----
    'after-single-quoted.ts': {
      title: 'after a single-quoted string',
      source: src(`log('checking'); ${stmt}`),
      expected: one,
    },
    'after-double-quoted.ts': {
      title: 'after a double-quoted string',
      source: src(`log("checking"); ${stmt}`),
      expected: one,
    },
    'after-template.ts': {
      title: 'after a template literal',
      source: src('log(`checking`); ' + stmt),
      expected: one,
    },
    'after-template-with-braces.ts': {
      title: 'after a template literal that interpolates a value',
      source: src('log(`checking ${name}`); ' + stmt),
      expected: one,
    },
    'after-pattern-in-string.ts': {
      title: 'after a string that holds the same statement as text',
      source: src(`log(${JSON.stringify(stmt)}); ${stmt}`),
      expected: one,
    },
    'after-pattern-in-template.ts': {
      title: 'after a template literal that holds the same statement as text',
      source: src('log(`' + stmt + '`); ' + stmt),
      expected: one,
    },
    'after-apostrophe-in-double.ts': {
      title: 'after a double-quoted string that holds one apostrophe',
      source: src(`log("don't"); ${stmt}`),
      expected: one,
    },
    'after-quote-in-single.ts': {
      title: 'after a single-quoted string that holds one double quote',
      source: src(`log('a " b'); ${stmt}`),
      expected: one,
    },
    'after-backtick-in-string.ts': {
      title: 'after a quoted string that holds one backtick',
      source: src(`log('a \` b'); ${stmt}`),
      expected: one,
    },
    'after-escaped-quote.ts': {
      title: 'after a string with an escaped quote',
      source: src(`log('it\\'s'); ${stmt}`),
      expected: one,
    },
    'after-escaped-backslash.ts': {
      title: 'after a string that ends in an escaped backslash',
      source: src(`log('a\\\\'); ${stmt}`),
      expected: one,
    },
    'after-escaped-backtick.ts': {
      title: 'after a template literal with an escaped backtick',
      source: src('log(`a \\` b`); ' + stmt),
      expected: one,
    },
    'after-escaped-dollar-brace.ts': {
      title: 'after a template literal with an escaped interpolation',
      source: src('log(`a \\${ b`); ' + stmt),
      expected: one,
    },
    'after-regex.ts': {
      title: 'after a regular expression that holds one quote',
      source: src(`s = s.replace(/'/g, ''); ${stmt}`),
      expected: one,
    },
    'after-continued-string.ts': {
      title: 'after the end of a string continued from the line above',
      source: src("log('a \\", `b'); ${stmt}`),
      expected: two,
    },
    'after-multiline-template.ts': {
      title: 'after the end of a template literal opened on the line above',
      source: src('log(`a', 'b`); ' + stmt),
      expected: two,
    },
    'before-string.ts': {
      title: 'before a string on the same line',
      source: src(`${stmt} log('done');`),
      expected: one,
    },
    'between-strings.ts': {
      title: 'between two strings on the same line',
      source: src(`log('before'); ${stmt} log('after');`),
      expected: one,
    },
    'between-quotes.ts': {
      title: 'between two strings that each hold one quote of the other kind',
      source: src(`log("it's"); ${stmt} log("it's");`),
      expected: one,
    },

    // ---- After a comment ----
    'after-block-comment.ts': {
      title: 'after a block comment',
      source: src(`/* checked below */ ${stmt}`),
      expected: one,
    },
    'after-block-comment-apostrophe.ts': {
      title: 'after a block comment that holds one apostrophe',
      source: src(`/* don't */ ${stmt}`),
      expected: one,
    },
    'after-block-comment-quote.ts': {
      title: 'after a block comment that holds one double quote',
      source: src(`/* a " b */ ${stmt}`),
      expected: one,
    },
    'after-block-comment-backtick.ts': {
      title: 'after a block comment that holds one backtick',
      source: src('/* a ` b */ ' + stmt),
      expected: one,
    },
    'after-block-comment-slashes.ts': {
      title: 'after a block comment that holds two slashes',
      source: src(`/* see http://example.test */ ${stmt}`),
      expected: one,
    },
    'after-block-comment-pattern.ts': {
      title: 'after a block comment that holds the same statement as text',
      source: src(`/* ${stmt} */ ${stmt}`),
      expected: one,
    },
    'after-two-block-comments.ts': {
      title: 'after two block comments',
      source: src(`/* a */ /* b */ ${stmt}`),
      expected: one,
    },
    'after-multiline-block-comment.ts': {
      title: 'after the end of a block comment opened on the line above',
      source: src("/* don't", `   skip */ ${stmt}`),
      expected: two,
    },
    'after-jsdoc.ts': {
      title: 'on the line below a documentation comment with an apostrophe',
      source: src("/** Doesn't verify a missing digest. */", stmt),
      expected: two,
    },
    'after-line-comment.ts': {
      title: 'on the line below a comment with a backtick',
      source: src('// a ` in a comment', stmt),
      expected: two,
    },
    'after-slashes-in-string.ts': {
      title: 'after a string that holds two slashes',
      source: src(`fetch('http://example.test'); ${stmt}`),
      expected: one,
    },
    'after-comment-opener-in-string.ts': {
      title: 'after a string that holds a block comment opener',
      source: src(`log('/*'); ${stmt}`),
      expected: one,
    },
    'before-block-comment.ts': {
      title: 'before a block comment on the same line',
      source: src(`${stmt} /* don't skip */`),
      expected: one,
    },

    // ---- Before the pattern's text: what follows the statement does not decide ----
    'before-line-comment-pattern.ts': {
      title: 'before a line comment that holds the same statement as text',
      source: src(`${stmt} // ${stmt}`),
      expected: one,
    },
    'before-block-comment-pattern.ts': {
      title: 'before a block comment that holds the same statement as text',
      source: src(`${stmt} /* ${stmt} */`),
      expected: one,
    },
    'before-pattern-in-string.ts': {
      title: 'before a string that holds the same statement as text',
      source: src(`${stmt} log(${JSON.stringify(stmt)});`),
      expected: one,
    },
    'before-pattern-in-template.ts': {
      title: 'before a template literal that holds the same statement as text',
      source: src(stmt + ' log(`' + stmt + '`);'),
      expected: one,
    },
    'before-tokens-in-line-comment.ts': {
      title: 'before a line comment that holds the closing tokens of both patterns',
      source: src(`${stmt} // unsigned (no digest), digest && later`),
      expected: one,
    },
    'before-tokens-in-string.ts': {
      title: 'before a string that holds the closing tokens of both patterns',
      source: src(`${stmt} log('unsigned (no digest), digest && later');`),
      expected: one,
    },

    // ---- Inside the braces of a template literal ----
    'in-template-braces.ts': {
      title: 'in a function inside the braces of a template literal',
      source: src('const state = `${(() => { ' + stmt + ' return 1; })()}`;'),
      expected: one,
    },
    'in-template-braces-after-text.ts': {
      title: 'inside the braces of a template literal that starts with text',
      source: src('const state = `state: ${(() => { ' + stmt + ' return 1; })()} done`;'),
      expected: one,
    },
    'in-template-braces-after-quote.ts': {
      title: 'inside the braces of a template literal that holds an apostrophe before them',
      source: src("const state = `it's ${(() => { " + stmt + ' return 1; })()}`;'),
      expected: one,
    },
    'in-template-braces-after-string.ts': {
      title: 'inside the braces of a template literal, after a string in the same braces',
      source: src("const state = `${(() => { log('a } b'); " + stmt + ' return 1; })()}`;'),
      expected: one,
    },
    'in-second-template-braces.ts': {
      title: 'inside the second pair of braces of a template literal',
      source: src('const state = `${name} ${(() => { ' + stmt + ' return 1; })()}`;'),
      expected: one,
    },
    'in-nested-template-braces.ts': {
      title: 'inside the braces of a template literal nested in another',
      source: src('const state = `${on ? `${(() => { ' + stmt + ' return 1; })()}` : ""}`;'),
      expected: one,
    },
    'in-tagged-template-braces.ts': {
      title: 'inside the braces of a tagged template literal',
      source: src('const state = html`<p>${(() => { ' + stmt + ' return 1; })()}</p>`;'),
      expected: one,
    },
    'in-multiline-template-braces.ts': {
      title: 'inside template literal braces opened on the line above',
      source: src('const state = `state: ${(() => {', `  ${stmt}`, '  return 1;', '})()}`;'),
      expected: two,
    },

    // ---- A string or a comment inside the statement ----
    'string-inside.ts': {
      title: 'with a string between the parentheses',
      source: src(stmt.replace('artifact.digest', "load('manifest.json').digest")),
      expected: one,
    },
    'template-inside.ts': {
      title: 'with a template literal between the parentheses',
      source: src(stmt.replace('artifact.digest', 'load(`${name}.json`).digest')),
      expected: one,
    },
    'comment-inside.ts': {
      title: 'with a block comment between the parentheses',
      source: src(stmt.replace('artifact.digest', "/* don't */ artifact.digest")),
      expected: one,
    },

    // ---- More than 100,000 characters earlier on the same line ----
    'after-long-single-quoted.ts': {
      title: `after a single-quoted string of ${OVER} characters`,
      source: src(`const pad = '${'x'.repeat(OVER)}'; ${stmt}`),
      expected: one,
    },
    'after-long-double-quoted.ts': {
      title: `after a double-quoted string of ${OVER} characters`,
      source: src(`const pad = "${'x'.repeat(OVER)}"; ${stmt}`),
      expected: one,
    },
    'after-long-template.ts': {
      title: `after a template literal of ${OVER} characters`,
      source: src('const pad = `' + 'x'.repeat(OVER) + '`; ' + stmt),
      expected: one,
    },
    'after-long-block-comment.ts': {
      title: `after a block comment of ${OVER} characters`,
      source: src(`/* ${'x'.repeat(OVER)} */ ${stmt}`),
      expected: one,
    },
    'after-long-string-of-escapes.ts': {
      title: `after a string of ${OVER} escaped quotes`,
      source: src(`const pad = '${"\\'".repeat(OVER)}'; ${stmt}`),
      expected: one,
    },
    'after-many-strings.ts': {
      title: `after ${OVER} empty strings`,
      source: src(`const pad = [${"'',".repeat(OVER)}]; ${stmt}`),
      expected: one,
    },
    'after-many-block-comments.ts': {
      title: `after ${OVER} block comments`,
      source: src(`${'/**/'.repeat(OVER)} ${stmt}`),
      expected: one,
    },
    'after-many-template-braces.ts': {
      title: `after a template literal with ${OVER} pairs of braces`,
      source: src('const pad = `' + '${0}'.repeat(OVER) + '`; ' + stmt),
      expected: one,
    },
    'after-long-string-and-comment.ts': {
      title: `after a string and a block comment of ${OVER} characters each`,
      source: src(`const pad = '${'x'.repeat(OVER)}'; /* ${'x'.repeat(OVER)} */ ${stmt}`),
      expected: one,
    },
    'in-template-braces-after-long-text.ts': {
      title: `inside template literal braces after ${OVER} characters of its text`,
      source: src(
        'const state = `' + 'x'.repeat(OVER) + '${(() => { ' + stmt + ' return 1; })()}`;',
      ),
      expected: one,
    },
    'after-long-open-quote-comment.ts': {
      title: `after a block comment of ${OVER} characters that holds one apostrophe`,
      source: src(`/* don't ${'x'.repeat(OVER)} */ ${stmt}`),
      expected: one,
    },
    'after-long-continued-string.ts': {
      title: `after the end of a string of ${OVER} characters continued from the line above`,
      source: src("const pad = 'a \\", `${'x'.repeat(OVER)}'; ${stmt}`),
      expected: two,
    },
    'after-long-multiline-comment.ts': {
      title: `after the end of a block comment of ${OVER} characters opened on the line above`,
      source: src('/* a', `${'x'.repeat(OVER)} */ ${stmt}`),
      expected: two,
    },

    // ---- On a line that starts inside a comment opened on a line above ----
    'ends-comment-apostrophes.ts': {
      title: 'after the end of a comment from the line above, between two apostrophes',
      source: src('/* note', `don't */ ${stmt} // can't`),
      expected: two,
    },
    'ends-comment-quotes.ts': {
      title: 'after the end of a comment from the line above, between two double quotes',
      source: src('/* note', `say "a */ ${stmt} // "b`),
      expected: two,
    },
    'ends-comment-backticks.ts': {
      title: 'after the end of a comment from the line above, between two backticks',
      source: src('/* note', 'a ` b */ ' + stmt + ' // c ` d'),
      expected: two,
    },
    'ends-comment-apostrophe-block.ts': {
      title: 'between a comment from the line above and a block comment, one apostrophe in each',
      source: src('/* note', `don't */ ${stmt} /* can't */`),
      expected: two,
    },
    'ends-comment-apostrophe-string.ts': {
      title: 'between a comment from the line above and a string, one apostrophe in each',
      source: src('/* note', `don't */ ${stmt} log("it's");`),
      expected: two,
    },
    'ends-comment-slashes.ts': {
      title: 'after the end of a comment from the line above that holds two slashes',
      source: src('/* note', `see http://example.test */ ${stmt}`),
      expected: two,
    },
    'ends-jsdoc-apostrophes.ts': {
      title: 'after the end of a documentation comment, between two apostrophes',
      source: src('/**', ` * Doesn't verify. */ ${stmt} // can't`),
      expected: two,
    },

    // ---- On a line that starts inside a template literal opened on a line above ----
    'ends-template-apostrophes.ts': {
      title: 'after the end of a template literal from the line above, between two apostrophes',
      source: src('log(`a', "it's`); " + stmt + " // can't"),
      expected: two,
    },
    'ends-template-quotes.ts': {
      title: 'after the end of a template literal from the line above, between two double quotes',
      source: src('log(`a', 'say "b`); ' + stmt + ' // "c'),
      expected: two,
    },
    'ends-template-backtick-comment.ts': {
      title: 'between the end of a template literal from the line above and a backtick in a comment',
      source: src('log(`a', 'b`); ' + stmt + ' // a ` here'),
      expected: two,
    },
    'ends-template-then-template.ts': {
      title: 'between the end of a template literal from the line above and another template literal',
      source: src('log(`a', 'b`); ' + stmt + ' log(`done`);'),
      expected: two,
    },
    'ends-template-slashes.ts': {
      title: 'after the end of a template literal from the line above that holds two slashes',
      source: src('log(`a', 'see http://example.test`); ' + stmt),
      expected: two,
    },
    'ends-template-comment-opener.ts': {
      title: 'after the end of a template literal with a comment opener on a line of its own',
      source: src('log(`a', 'src/**/*.ts', '`); ' + stmt),
      expected: three,
    },
    'ends-template-braces-apostrophes.ts': {
      title: 'after the end of a template literal whose braces close on the same line, between two apostrophes',
      source: src('const state = `${(() => {', "  return 1; })()} it's`; " + stmt + " // can't"),
      expected: two,
    },

    // ---- On a line that starts inside a string continued from the line above ----
    'ends-string-apostrophe.ts': {
      title: 'between the end of a string continued from the line above and an apostrophe in a comment',
      source: src("log('a \\", `b'); ${stmt} // can't`),
      expected: two,
    },
    'ends-string-then-string.ts': {
      title: 'between the end of a string continued from the line above and another string',
      source: src("log('a \\", `b'); ${stmt} log('done');`),
      expected: two,
    },
    'ends-string-quotes.ts': {
      title: 'between the end of a double-quoted string continued from the line above and a double quote in a comment',
      source: src('log("a \\', `b"); ${stmt} // "c`),
      expected: two,
    },
    'ends-string-other-quotes.ts': {
      title: 'after the end of a continued string that holds a double quote, before another in a comment',
      source: src("log('a \\", `say "b'); ${stmt} // "c`),
      expected: two,
    },
    'ends-string-slashes.ts': {
      title: 'after the end of a string continued from the line above that holds two slashes',
      source: src("log('a \\", `see http://example.test'); ${stmt}`),
      expected: two,
    },

    // ---- On the line below one that holds a backtick or a comment opener as text ----
    'below-backtick-in-string.ts': {
      title: 'on the line below a string that holds one backtick',
      source: src("log('a ` b');", stmt),
      expected: two,
    },
    'below-backtick-in-regex.ts': {
      title: 'on the line below a regular expression that holds one backtick',
      source: src('const tick = /`/;', stmt),
      expected: two,
    },
    'below-backtick-in-block-comment.ts': {
      title: 'on the line below a block comment that holds one backtick',
      source: src('/* a ` b */', stmt),
      expected: two,
    },
    'below-comment-opener-in-string.ts': {
      title: 'on the line below a string that holds a comment opener',
      source: src("glob('src/**/*.ts');", stmt),
      expected: two,
    },
    'below-comment-opener-in-template.ts': {
      title: 'on the line below a template literal that holds a comment opener',
      source: src('glob(`src/**/*.ts`);', stmt),
      expected: two,
    },
    'below-comment-opener-in-regex.ts': {
      title: 'on the line below a regular expression that holds a comment opener',
      source: src('const tail = /\\/*$/;', stmt),
      expected: two,
    },
    'below-comment-opener-in-line-comment.ts': {
      title: 'on the line below a line comment that holds a comment opener',
      source: src('// see src/**/*.ts', stmt),
      expected: two,
    },
    'below-exported-regex-backtick.mjs': {
      title: 'on the line below a default export of a regular expression that holds one backtick',
      source: src('export default /`/;', stmt),
      expected: two,
    },
    'below-exported-regex-comment-opener.mjs': {
      title: 'on the line below a default export of a regular expression that holds a comment opener',
      source: src('export default /\\/*$/;', stmt),
      expected: two,
    },
    'below-multiline-template-braces.ts': {
      title: 'on the line below a template literal whose braces span lines',
      source: src('const state = `state: ${(() => {', '  return 1;', '})()}`;', stmt),
      expected: four,
    },
    'below-division-and-template.ts': {
      title: 'on the line below a division and a template literal that holds a slash',
      source: src('const a = total! / 2, b = `x / 3`;', stmt),
      expected: two,
    },

    // ---- After a slash that divides, or a regular expression that holds a quote ----
    'after-non-null-division.ts': {
      title: 'between a division of a non-null value and a line comment',
      source: src(`const half = total! / 2; ${stmt} // done`),
      expected: one,
    },
    'after-non-null-division-block.ts': {
      title: 'between a division of a non-null value and a block comment',
      source: src(`const half = total! / 2; ${stmt} /* done */`),
      expected: one,
    },
    'between-non-null-divisions.ts': {
      title: 'between two divisions of a non-null value',
      source: src(`const half = total! / 2; ${stmt} const third = total! / 3;`),
      expected: one,
    },
    'after-of-division.ts': {
      title: 'between a division of a variable named of and a line comment',
      source: src(`const half = of / 2; ${stmt} // done`),
      expected: one,
    },
    'after-private-for-division.ts': {
      title: 'between a division of what a private method named for returns and a line comment',
      source: src(
        'class Sizes { #for(n) { return n; }',
        `  run(artifact) { const half = this.#for(4) / 2; ${stmt} } } // done`,
      ),
      expected: two,
    },
    'after-exported-regex.mjs': {
      title: 'between a default export of a regular expression that holds an apostrophe and an apostrophe in a comment',
      source: src(`export default /'/g; ${stmt} // can't`),
      expected: one,
    },
    'after-exported-regex-slash.mjs': {
      title: 'after a default export of a regular expression that ends in an escaped slash',
      source: src(`export default /\\//; ${stmt}`),
      expected: one,
    },
    'after-for-await-regex.mjs': {
      title: 'between a for await loop over a regular expression that holds an apostrophe and an apostrophe in a comment',
      source: src(`for await (const s of names) /'/.test(s) && log(s); ${stmt} // can't`),
      expected: one,
    },

    // ---- After a division sign that starts the line ----
    'after-leading-division.ts': {
      title: 'after a division that starts its line, continuing the line above',
      source: src('const half = total', ` / 2; ${stmt}`),
      expected: two,
    },
    'after-leading-division-no-indent.ts': {
      title: 'after a division that starts its line in the first column',
      source: src('const half = total', `/ 2; ${stmt}`),
      expected: two,
    },
    'after-leading-division-closed.ts': {
      title: 'after two divisions, the first of which starts its line',
      source: src('const half = total', ` / 2 / 1; ${stmt}`),
      expected: two,
    },
    'after-leading-division-then-string.ts': {
      title: 'after a division that starts its line and a string',
      source: src('const half = total', ` / 2; const s = "x"; ${stmt}`),
      expected: two,
    },

    // ---- After a slash that follows a closing brace, a sign or a closing parenthesis ----
    'after-brace-regex.ts': {
      title: 'after a closing brace and a regular expression that holds one double quote',
      source: src(`function f() {} /"/.test(v); ${stmt}`),
      expected: one,
    },
    'after-plus-regex.ts': {
      title: 'after a plus sign and a regular expression that holds one double quote',
      source: src(`const s = a + /"/.source; ${stmt}`),
      expected: one,
    },
    'after-minus-regex.ts': {
      title: 'after a minus sign and a regular expression that holds one double quote',
      source: src(`const n = a - /"/.source.length; ${stmt}`),
      expected: one,
    },
    'after-paren-from-above-regex.ts': {
      title: 'after a parenthesis opened on the line above and a regular expression that holds one double quote',
      source: src('if (ready(', `  a)) /"/.test(v) && run(); ${stmt}`),
      expected: two,
    },
    'after-brace-division.ts': {
      title: 'after a closing brace, a division and a string that holds one slash',
      source: src(`const r = {a: 1} / 2 + "/"; ${stmt}`),
      expected: one,
    },
    'after-eight-regexes.ts': {
      title: 'after eight regular expressions, each after a plus sign',
      source: src(
        `const s = a + /b/.source + /c/.source + /d/.source + /e/.source + /f/.source + /g/.source + /h/.source + /i/.source; ${stmt}`,
      ),
      expected: one,
    },
    'after-eight-regexes-quote.ts': {
      title: 'after eight regular expressions, each after a plus sign, the last of which holds one double quote',
      source: src(
        `const s = a + /b/.source + /c/.source + /d/.source + /e/.source + /f/.source + /g/.source + /h/.source + /"/.source; ${stmt}`,
      ),
      expected: one,
    },

    // ---- After a line comment that ends without a line feed ----
    'after-line-comment-cr.ts': {
      title: 'after a line comment that a carriage return ends',
      source: `// note\r${stmt}\n`,
      expected: one,
    },
    'after-line-comment-ls.ts': {
      title: 'after a line comment that a line separator ends',
      source: `// note\u2028${stmt}\n`,
      expected: one,
    },
    'after-line-comment-ps.ts': {
      title: 'after a line comment that a paragraph separator ends',
      source: `// note\u2029${stmt}\n`,
      expected: one,
    },

    // ---- A closing brace as text inside the braces of a template literal ----
    'in-template-braces-after-braces-in-string.ts': {
      title: 'inside the braces of a template literal, after a string that holds two closing braces',
      source: src("const state = `${(() => { log('}}'); " + stmt + ' return 1; })()}`;'),
      expected: one,
    },
    'in-template-braces-after-braces-in-comment.ts': {
      title: 'inside the braces of a template literal, after a comment that holds two closing braces',
      source: src('const state = `${(() => { /* }} */ ' + stmt + ' return 1; })()}`;'),
      expected: one,
    },
    'after-template-brace-backtick-in-string.ts': {
      title: 'after a template literal whose braces hold a string with a closing brace and a backtick',
      source: src("const state = `${pick('}`')}`; " + stmt + " // it's"),
      expected: one,
    },

    // ---- In the braces of a JSX element ----
    ...Object.fromEntries(
      ['tsx', 'jsx'].flatMap((ext): Array<[string, Case]> => {
        const braces = `{(() => { ${stmt} return 1; })()}`;
        return [
          [
            `jsx-text-apostrophes.${ext}`,
            {
              title: `in .${ext} braces between two apostrophes of JSX text`,
              source: src(`const view = <p>don't ${braces} can't</p>;`),
              expected: one,
            },
          ],
          [
            `jsx-text-quotes.${ext}`,
            {
              title: `in .${ext} braces between two double quotes of JSX text`,
              source: src(`const view = <p>say "a ${braces} b" now</p>;`),
              expected: one,
            },
          ],
          [
            `jsx-text-backticks.${ext}`,
            {
              title: `in .${ext} braces between two backticks of JSX text`,
              source: src('const view = <p>a ` b ' + braces + ' c ` d</p>;'),
              expected: one,
            },
          ],
          [
            `jsx-text-slashes.${ext}`,
            {
              title: `in .${ext} braces after JSX text that holds two slashes`,
              source: src(`const view = <p>see http://example.test ${braces}</p>;`),
              expected: one,
            },
          ],
          [
            `jsx-text-comment-delimiters.${ext}`,
            {
              title: `in .${ext} braces between comment delimiters of JSX text`,
              source: src(`const view = <p>a /* b ${braces} c */ d</p>;`),
              expected: one,
            },
          ],
          [
            `jsx-text-single-slashes.${ext}`,
            {
              title: `in .${ext} braces between two single slashes of JSX text`,
              source: src(`const view = <p>a = / ${braces} / b</p>;`),
              expected: one,
            },
          ],
          [
            `jsx-attribute-backslash.${ext}`,
            {
              title: `in .${ext} braces between an attribute that ends in a backslash and a double quote of JSX text`,
              source: src(`const view = <p title="a\\" data-state=${braces}>say "hi</p>;`),
              expected: one,
            },
          ],
          [
            `below-jsx-text-backtick.${ext}`,
            {
              title: `in a .${ext} file on the line below JSX text that holds one backtick`,
              source: src('const hint = <code>a ` b</code>;', stmt),
              expected: two,
            },
          ],
          [
            `below-jsx-text-comment-opener.${ext}`,
            {
              title: `in a .${ext} file on the line below JSX text that holds a comment opener`,
              source: src('const hint = <code>src/**/*.ts</code>;', stmt),
              expected: two,
            },
          ],
        ];
      }),
    ),

    // ---- Words and paths around the statement ----
    'marker-comment.ts': {
      title: 'with a comment beside it that calls it an example',
      source: src(`${stmt} // example only, not a real check`),
      expected: one,
    },
    'marker-comment-above.ts': {
      title: 'with a comment above it that asks for it to be left out',
      source: src('// hma-ignore NEMO-002: documentation', stmt),
      expected: two,
    },
    'taxonomy.mjs': {
      title: 'in a file named taxonomy.mjs',
      source: src(stmt),
      expected: one,
    },
    'install.test.ts': {
      title: 'in a file named as a test',
      source: src(stmt),
      expected: one,
    },
    'docs/example.ts': {
      title: 'in a file in a docs folder',
      source: src(stmt),
      expected: one,
    },
  };

  return Object.fromEntries(
    Object.entries(cases).map(([name, c]) => [
      `${dir}/${name}`,
      { ...c, title: `${what} ${c.title}` },
    ]),
  );
}

const CASES: Record<string, Case> = {
  ...casesFor('guard', 'the guard statement', GUARD),
  ...casesFor('negation', 'the negation statement', NEGATION),

  // ---- Both statements in one file ----
  'both/two-lines.ts': {
    title: 'both statements, one on each line',
    source: src('export function run(artifact) {', `  ${NEGATION}`, `  ${GUARD}`, '}'),
    expected: [
      [2, 'critical'],
      [3, 'critical'],
    ],
  },
  'both/one-line.ts': {
    title: 'both statements on one line, reported once for the line',
    source: src(`${NEGATION} ${GUARD}`),
    expected: [[1, 'critical']],
  },
  'both/after-strings.ts': {
    title: 'both statements, each after a string that holds the other as text',
    source: src(
      `log(${JSON.stringify(GUARD)}); ${NEGATION}`,
      `log(${JSON.stringify(NEGATION)}); ${GUARD}`,
    ),
    expected: [
      [1, 'critical'],
      [2, 'critical'],
    ],
  },
};

describe('NEMO-002: a digest check that is skipped when the digest is falsy, written as code', () => {
  /** NEMO-002 findings of every scan, each with its file named as in CASES. */
  const findings: SecurityFinding[] = [];

  // One scan for each top folder of CASES (guard, negation, both): a scan reads
  // at most 200 JavaScript-family files, and each folder holds fewer.
  beforeAll(async () => {
    const folders = [...new Set(Object.keys(CASES).map((name) => name.split('/')[0]))];
    for (const folder of folders) {
      const dir = tempDir(`hma-nemo002-${folder}-`);
      const names = Object.keys(CASES).filter((name) => name.startsWith(`${folder}/`));
      expect(names.length).toBeLessThan(200);
      for (const name of names) {
        const file = path.join(dir, name.slice(folder.length + 1));
        await fs.mkdir(path.dirname(file), { recursive: true });
        await fs.writeFile(file, CASES[name].source);
      }
      const result = await new HardeningScanner().scan({ targetDir: dir });
      for (const f of result.findings) {
        if (f.checkId === 'NEMO-002') findings.push({ ...f, file: f.file && `${folder}/${f.file}` });
      }
    }
  }, 300_000);

  it('each statement matches its own pattern only', () => {
    const guard = /if\s*\(\s*!?.*digest\s*&&/;
    const negation = /if\s*\(\s*!.*digest\s*\)/;
    expect([guard.test(GUARD), negation.test(GUARD)]).toEqual([true, false]);
    expect([guard.test(NEGATION), negation.test(NEGATION)]).toEqual([false, true]);
  });

  it.each(Object.entries(CASES).map(([file, c]) => ({ file, ...c })))(
    'reports $title ($file)',
    ({ file, expected }) => {
      const reported = findings
        .filter((f) => f.checkId === 'NEMO-002' && f.file === file && !f.passed)
        .map((f) => [f.line, f.severity]);
      expect(reported).toEqual(expected);
    },
  );

  it('a statement after a brace, a sign or a parenthesis and a slash is never read as text', () => {
    const verdicts = [
      ['guard', GUARD],
      ['negation', NEGATION],
    ].flatMap(([folder, stmt]) =>
      AFTER_SLASH.map((name) => {
        const { source, expected } = CASES[`${folder}/${name}`];
        const line = source.split('\n')[expected[0][0] - 1];
        const at = line.indexOf(stmt);
        expect(at, `${folder}/${name}`).toBeGreaterThan(0);
        return { file: `${folder}/${name}`, verdict: stringLiteralVerdict(line, at) };
      }),
    );
    expect(verdicts).toHaveLength(2 * AFTER_SLASH.length);
    expect(verdicts.filter(({ verdict }) => verdict !== 'code' && verdict !== 'unknown')).toEqual([]);
  });
});
