/**
 * The AST-CRED-003 and AST-CRED-001 rows of a value written in quotes in a
 * Python file that also holds a call passing a name as a keyword argument.
 *
 * Each case is one file, `report.py`, in a directory of its own, scanned the
 * way `secure` scans it with no flag, setting or ignore file: the static
 * checks, then the semantic pass merged over them. It expects every finding of
 * the two rules on the file: check id and severity, and the cited line.
 *
 * The values: 48 mixed-case characters under a name that is a credential word
 * (`token`), the same under a name that holds none (`label`), and a GitHub
 * token. The name arguments: the one of #1239
 * (`tokenizer_provenance=tokenizer_provenance`), a credential word passed
 * under its own spelling (`secret=secret`), and an attribute of an object.
 *
 * The layouts: the value in a place against the call, the call written on one
 * line and over several; the value in a comment; a file whose strings or
 * brackets do not close. Each layout puts the value before the name argument
 * in the file or after it. `keyword-argument-located-value-line.test.ts`
 * writes the value in each string form of Python.
 *
 * `HELD` lists the blocks. A block is every value of its list beside every
 * name argument of its list in every layout of its list, and its title is
 * written from those three lists, so a title names what its block holds. The
 * name of a test gives the value, the layout, the name argument and the rows.
 *
 * A row that names the first long run of the file cites the argument of #1239
 * where that stands on an earlier line than the value. The line of such a row
 * is left open, as `keyword-argument-credentials-pinned.test.ts` leaves it;
 * its check id and severity are stated, and that it is the one row of its
 * rule on the file.
 *
 * The values are drawn at run time from a fixed seed, so no credential-shaped
 * literal sits in the repository and every run draws the same ones. The seed is
 * in the name of the outer block, so a failure prints it.
 */

import { describe, it, expect } from 'vitest';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';
import { tempDir } from '../helpers/temp-dir';

const SEED = 0x1239d;
const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const MIXED = LOWER.toUpperCase() + LOWER + '0123456789';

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

/**
 * `n` characters drawn from `MIXED`: a letter first, a lowercase and an
 * uppercase letter among them, no marker word, and not hexadecimal throughout.
 */
function draw(n: number): string {
  for (;;) {
    let s = '';
    for (let i = 0; i < n; i++) s += MIXED[nextIndex(MIXED.length)];
    if (/^[A-Za-z]/.test(s) && !MARKER.test(s) && /[a-z]/.test(s) && /[A-Z]/.test(s) && !/^[0-9a-fA-F]+$/.test(s)) return s;
  }
}

const mixedCase = draw(48);
const githubToken = `ghp_${draw(36)}`;

/** A value and the name it is written under. */
interface Value {
  name: string;
  key: string;
  text: string;
  /** Whether a vendor prefix names the value. */
  vendor: boolean;
}

const UNDER_A_CREDENTIAL_WORD: Value = { name: 'a mixed-case value under token', key: 'token', text: mixedCase, vendor: false };
const UNDER_ANOTHER_NAME: Value = { name: 'a mixed-case value under label', key: 'label', text: mixedCase, vendor: false };
const GITHUB_TOKEN: Value = { name: 'a GitHub token under token', key: 'token', text: githubToken, vendor: true };

/** The value assigned in a statement of its own. */
const assigned = (v: Value): string => `${v.key} = "${v.text}"`;
/** The value passed as a keyword argument. */
const passed = (v: Value): string => `${v.key}="${v.text}"`;

/** A keyword argument that passes a name. */
interface NameArgument {
  kind: 'issue' | 'word' | 'attribute';
  name: string;
  left: string;
  right: string;
}

const ISSUE: NameArgument = { kind: 'issue', name: 'the argument of #1239', left: 'tokenizer_provenance', right: 'tokenizer_provenance' };
const WORD: NameArgument = { kind: 'word', name: 'secret=secret', left: 'secret', right: 'secret' };
const ATTRIBUTE: NameArgument = {
  kind: 'attribute',
  name: 'an argument that passes an attribute of an object',
  left: 'tokenizer_provenance',
  right: 'report.tokenizer_provenance',
};

const written = (a: NameArgument): string => `${a.left}=${a.right}`;

/** One finding: check id, severity, cited line (`undefined` where the line is left open). */
type Row = [checkId: string, severity: string | undefined, line: number | undefined];

const RULES = ['AST-CRED-001', 'AST-CRED-003'];

/** Every failing row of the two rules on a tree that holds the one file `report.py`. */
async function reported(lines: string[]): Promise<Row[]> {
  const dir = tempDir('hma-keyword-argument-beside-');
  writeFileSync(join(dir, 'report.py'), lines.map(l => `${l}\n`).join(''), 'utf-8');
  const statics = await new HardeningScanner().scan({ targetDir: dir });
  const { mergedFindings } = await runNanoMindScan(dir, statics.findings, statics.projectType);
  const rows = mergedFindings.filter(f => RULES.includes(f.checkId) && !f.passed);
  expect(rows.map(f => f.file), 'the file each row names').toEqual(rows.map(() => 'report.py'));
  return rows
    .map((f): Row => [f.checkId, f.severity, f.line])
    .sort((a, b) => a[0].localeCompare(b[0]) || (a[2] ?? 0) - (b[2] ?? 0));
}

/** The 1-based line of the first line of `lines` that holds `text`. */
function lineOf(lines: string[], text: string): number {
  const at = lines.findIndex(l => l.includes(text));
  if (at < 0) throw new Error(`no line holds ${text}`);
  return at + 1;
}

/**
 * The rows of a file: the value's own on its line. The row that names the
 * first long run of the file has its line left open where the argument of
 * #1239 stands on an earlier line than the value.
 */
function rowsFor(lines: string[], value: Value, argument: NameArgument): Row[] {
  const line = lineOf(lines, value.text);
  const first = argument.kind === 'issue' && lineOf(lines, `${argument.left}=`) < line ? undefined : line;
  return value.vendor
    ? [['AST-CRED-001', 'high', first], ['AST-CRED-003', 'critical', line]]
    : [['AST-CRED-003', 'high', first]];
}

const titleOf = (rows: Row[]): string =>
  rows.map(([id, severity, line]) => `${id} ${severity}${line === undefined ? '' : ` on line ${line}`}`).join(', ');

/** Scans `lines` and expects `rows`: ids and severities of every row, and each stated line. */
async function expectRows(lines: string[], rows: Row[]): Promise<void> {
  const found = await reported(lines);
  expect(found.map(([id, severity]) => [id, severity])).toEqual(rows.map(([id, severity]) => [id, severity]));
  rows.forEach(([id, , line], i) => {
    if (line !== undefined) expect(found[i][2], `the line ${id} cites`).toBe(line);
  });
}

/** The call that passes the name: on one line, or with the argument on a line of its own. */
const call = (argument: string, several: boolean): string[] =>
  several ? ['build(', `    ${argument},`, ')'] : [`build(${argument})`];

/** A file around one value and one name argument. */
interface Layout {
  name: string;
  lines(value: Value, argument: NameArgument): string[];
}

/** A place of the value against the call, as two layouts: the call on one line, and over several. */
const inEachCallForm = (name: string, lines: (value: Value, argument: string, several: boolean) => string[]): Layout[] =>
  [false, true].map(several => ({
    name: `${name}, the call ${several ? 'over several lines' : 'on one line'}`,
    lines: (v, a) => lines(v, written(a), several),
  }));

const PLACE_BEFORE: Layout[] = [
  ...inEachCallForm('before the call on its line', (v, a, several) => {
    const c = call(a, several);
    return ['import http', `${assigned(v)}; ${c[0]}`, ...c.slice(1)];
  }),
  ...inEachCallForm('on the line above the call', (v, a, several) => [assigned(v), ...call(a, several)]),
  ...inEachCallForm('in a statement two lines above the call', (v, a, several) => [assigned(v), 'import http', ...call(a, several)]),
  ...inEachCallForm('as the argument before the name argument', (v, a, several) =>
    several ? ['build(', `    ${passed(v)},`, `    ${a},`, ')'] : ['import http', `build(${passed(v)}, ${a})`],
  ),
  ...inEachCallForm('in a function above the one that holds the call', (v, a, several) => [
    'def load():',
    `    ${assigned(v)}`,
    '',
    'def report():',
    ...call(a, several).map(l => `    ${l}`),
  ]),
];

const PLACE_AFTER: Layout[] = [
  ...inEachCallForm('after the call on its line', (v, a, several) => {
    const c = call(a, several);
    return ['import http', ...c.slice(0, -1), `${c[c.length - 1]}; ${assigned(v)}`];
  }),
  ...inEachCallForm('on the line below the call', (v, a, several) => [...call(a, several), assigned(v)]),
  ...inEachCallForm('as the argument after the name argument', (v, a, several) =>
    several ? ['build(', `    ${a},`, `    ${passed(v)},`, ')'] : ['import http', `build(${a}, ${passed(v)})`],
  ),
  ...inEachCallForm('in a function below the one that holds the call', (v, a, several) => [
    'def report():',
    ...call(a, several).map(l => `    ${l}`),
    '',
    'def load():',
    `    ${assigned(v)}`,
  ]),
];

const COMMENT_BEFORE: Layout[] = [
  { name: 'in a comment on the line above the call', lines: (v, a) => [`# ${assigned(v)}`, `build(${written(a)})`] },
  {
    name: 'in a comment inside the call, above the name argument',
    lines: (v, a) => ['build(', `    # ${passed(v)}`, `    ${written(a)},`, ')'],
  },
  {
    name: 'in a comment of a function above the one that holds the call',
    lines: (v, a) => ['def load():', `    # ${assigned(v)}`, '    pass', '', 'def report():', `    build(${written(a)})`],
  },
];

const COMMENT_AFTER: Layout[] = [
  { name: 'in a comment on the line below the call', lines: (v, a) => [`build(${written(a)})`, `# ${assigned(v)}`] },
  { name: 'in a comment after the call on its line', lines: (v, a) => ['import http', `build(${written(a)})  # ${passed(v)}`] },
  {
    name: 'in a comment on the line of the name argument',
    lines: (v, a) => ['build(', `    ${written(a)},  # ${passed(v)}`, ')'],
  },
  {
    name: 'in a comment inside the call, below the name argument',
    lines: (v, a) => ['build(', `    ${written(a)},`, `    # ${passed(v)}`, ')'],
  },
  {
    name: 'in a comment between the equals sign and the name',
    lines: (v, a) => ['build(', `    ${a.left}=  # ${passed(v)}`, `    ${a.right},`, ')'],
  },
];

const NOT_CLOSED_BEFORE: Layout[] = [
  { name: 'above a call with no closing parenthesis', lines: (v, a) => [assigned(v), `build(${written(a)}`] },
  {
    name: 'in a string with no closing quote, above the call',
    lines: (v, a) => [`${v.key} = "${v.text}`, `build(${written(a)})`],
  },
  {
    name: 'above an unclosed triple quote that stands above the call',
    lines: (v, a) => [assigned(v), 'note = """', `build(${written(a)})`],
  },
];

const NOT_CLOSED_AFTER: Layout[] = [
  { name: 'below a call with no closing parenthesis', lines: (v, a) => [`build(${written(a)}`, assigned(v)] },
  {
    name: 'as the last argument of a call with no closing parenthesis',
    lines: (v, a) => ['import http', `build(${written(a)}, ${passed(v)}`],
  },
  {
    name: 'in a call of its own with no closing parenthesis, below the call',
    lines: (v, a) => [`build(${written(a)})`, `connect(${passed(v)}`],
  },
  {
    name: 'in a string with no closing quote, below the call',
    lines: (v, a) => [`build(${written(a)})`, `${v.key} = "${v.text}`],
  },
  {
    name: 'below the call, both below an unclosed triple quote',
    lines: (v, a) => ['note = """', `build(${written(a)})`, assigned(v)],
  },
  {
    name: 'below an unclosed triple quote that stands below the call',
    lines: (v, a) => [`build(${written(a)})`, 'note = """', assigned(v)],
  },
  {
    name: 'below the call, both below a string with no closing quote on its line',
    lines: (v, a) => ['note = "a', `build(${written(a)})`, assigned(v)],
  },
  {
    name: 'below the call, both below a closing bracket with no opening one',
    lines: (v, a) => ['note = ]', `build(${written(a)})`, assigned(v)],
  },
  {
    name: 'below the call, both below a parenthesis closed by a bracket',
    lines: (v, a) => ['note = (1]', `build(${written(a)})`, assigned(v)],
  },
  { name: 'below a call closed by a bracket', lines: (v, a) => [`build(${written(a)}]`, assigned(v)] },
  {
    name: 'below the call, both below a bracket that is not closed',
    lines: (v, a) => ['note = [', `build(${written(a)})`, assigned(v)],
  },
];

/** The layouts that put the value on one side of the name argument, by kind of layout. */
interface Side {
  name: string;
  kinds: Array<[name: string, layouts: Layout[]]>;
}

const BEFORE: Side = {
  name: 'the value before the name argument in the file',
  kinds: [
    ['the place of the value against the call', PLACE_BEFORE],
    ['the value in a comment', COMMENT_BEFORE],
    ['a file whose strings or brackets do not close', NOT_CLOSED_BEFORE],
  ],
};

const AFTER: Side = {
  name: 'the value after the name argument in the file',
  kinds: [
    ['the place of the value against the call', PLACE_AFTER],
    ['the value in a comment', COMMENT_AFTER],
    ['a file whose strings or brackets do not close', NOT_CLOSED_AFTER],
  ],
};

/** A block: every value of `values` beside every argument of `beside` in every layout of `sides`. */
interface Block {
  values: Value[];
  beside: NameArgument[];
  sides: Side[];
}

const HELD: Block[] = [
  { values: [UNDER_A_CREDENTIAL_WORD, GITHUB_TOKEN], beside: [ISSUE, WORD, ATTRIBUTE], sides: [BEFORE, AFTER] },
  { values: [UNDER_ANOTHER_NAME], beside: [ISSUE], sides: [BEFORE, AFTER] },
  { values: [UNDER_ANOTHER_NAME], beside: [WORD, ATTRIBUTE], sides: [AFTER] },
];

const named = (items: Array<{ name: string }>): string => items.map(i => i.name).join('; ');

describe(`the rows of a quoted value in a Python file that passes a name as a keyword argument (seed ${SEED})`, () => {
  for (const block of HELD) {
    describe(`${named(block.values)}, beside ${named(block.beside)}`, () => {
      for (const side of block.sides) {
        for (const [kind, layouts] of side.kinds) {
          describe(`${side.name}: ${kind}`, () => {
            for (const layout of layouts) {
              for (const argument of block.beside) {
                for (const value of block.values) {
                  const lines = layout.lines(value, argument);
                  const rows = rowsFor(lines, value, argument);
                  it(`${value.name} ${layout.name}, beside ${argument.name}: ${titleOf(rows)}`, async () => {
                    await expectRows(lines, rows);
                  }, 120_000);
                }
              }
            }
          });
        }
      }
    });
  }
});
