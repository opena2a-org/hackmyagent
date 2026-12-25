import { describe, it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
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

/** The cases that hold for either pattern, built once for each statement. */
function casesFor(dir: string, what: string, stmt: string): Record<string, Case> {
  const one: Array<[number, string]> = [[1, 'critical']];
  const two: Array<[number, string]> = [[2, 'critical']];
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
  let findings: SecurityFinding[];

  beforeAll(async () => {
    const dir = tempDir('hma-nemo002-');
    for (const [name, { source }] of Object.entries(CASES)) {
      const file = path.join(dir, name);
      await fs.mkdir(path.dirname(file), { recursive: true });
      await fs.writeFile(file, source);
    }
    findings = (await new HardeningScanner().scan({ targetDir: dir })).findings;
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
});
