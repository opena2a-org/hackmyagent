/**
 * A value written in quotes in a Python file that also holds a call passing a
 * name as a keyword argument is reported by AST-CRED-003, and by AST-CRED-001
 * where that rule applies, wherever the value stands against the call.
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
 * The first block puts the value in each place against the call, the call
 * written on one line and over several. The second writes the value in a
 * comment. The third holds files whose strings or brackets do not close.
 * `keyword-argument-located-value-line.test.ts` writes the value in each
 * string form of Python.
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

const NAME_ARGUMENTS: NameArgument[] = [
  { kind: 'issue', name: 'the argument of #1239', left: 'tokenizer_provenance', right: 'tokenizer_provenance' },
  { kind: 'word', name: 'secret=secret', left: 'secret', right: 'secret' },
  { kind: 'attribute', name: 'an argument that passes an attribute of an object', left: 'tokenizer_provenance', right: 'report.tokenizer_provenance' },
];

const written = (a: NameArgument): string => `${a.left}=${a.right}`;

/** The values a layout is held with, by the kind of the name argument beside them. */
type Held = Record<NameArgument['kind'], Value[]>;

const EACH_VALUE = [UNDER_A_CREDENTIAL_WORD, UNDER_ANOTHER_NAME, GITHUB_TOKEN];
const EVERY: Held = { issue: EACH_VALUE, word: EACH_VALUE, attribute: EACH_VALUE };
/** The values held where the value stands in the file before the name argument. */
const VALUE_FIRST: Held = {
  issue: EACH_VALUE,
  word: [UNDER_A_CREDENTIAL_WORD, GITHUB_TOKEN],
  attribute: [UNDER_A_CREDENTIAL_WORD, GITHUB_TOKEN],
};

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

interface Place {
  name: string;
  held: Held;
  lines(value: Value, argument: string, several: boolean): string[];
}

const PLACES: Place[] = [
  {
    name: 'before the call on its line',
    held: VALUE_FIRST,
    lines: (v, a, several) => {
      const c = call(a, several);
      return ['import http', `${assigned(v)}; ${c[0]}`, ...c.slice(1)];
    },
  },
  {
    name: 'after the call on its line',
    held: EVERY,
    lines: (v, a, several) => {
      const c = call(a, several);
      return ['import http', ...c.slice(0, -1), `${c[c.length - 1]}; ${assigned(v)}`];
    },
  },
  { name: 'on the line above the call', held: VALUE_FIRST, lines: (v, a, several) => [assigned(v), ...call(a, several)] },
  {
    name: 'in a statement two lines above the call',
    held: VALUE_FIRST,
    lines: (v, a, several) => [assigned(v), 'import http', ...call(a, several)],
  },
  { name: 'on the line below the call', held: EVERY, lines: (v, a, several) => [...call(a, several), assigned(v)] },
  {
    name: 'as the argument after the name argument',
    held: EVERY,
    lines: (v, a, several) =>
      several ? ['build(', `    ${a},`, `    ${passed(v)},`, ')'] : ['import http', `build(${a}, ${passed(v)})`],
  },
  {
    name: 'as the argument before the name argument',
    held: VALUE_FIRST,
    lines: (v, a, several) =>
      several ? ['build(', `    ${passed(v)},`, `    ${a},`, ')'] : ['import http', `build(${passed(v)}, ${a})`],
  },
  {
    name: 'in a function above the one that holds the call',
    held: VALUE_FIRST,
    lines: (v, a, several) => ['def load():', `    ${assigned(v)}`, '', 'def report():', ...call(a, several).map(l => `    ${l}`)],
  },
  {
    name: 'in a function below the one that holds the call',
    held: EVERY,
    lines: (v, a, several) => ['def report():', ...call(a, several).map(l => `    ${l}`), '', 'def load():', `    ${assigned(v)}`],
  },
];

/** A file of fixed layout around one value and one name argument. */
interface Layout {
  name: string;
  held: Held;
  lines(value: Value, argument: NameArgument): string[];
}

const IN_A_COMMENT: Layout[] = [
  { name: 'in a comment on the line above the call', held: VALUE_FIRST, lines: (v, a) => [`# ${assigned(v)}`, `build(${written(a)})`] },
  { name: 'in a comment on the line below the call', held: EVERY, lines: (v, a) => [`build(${written(a)})`, `# ${assigned(v)}`] },
  { name: 'in a comment after the call on its line', held: EVERY, lines: (v, a) => ['import http', `build(${written(a)})  # ${passed(v)}`] },
  {
    name: 'in a comment on the line of the name argument',
    held: EVERY,
    lines: (v, a) => ['build(', `    ${written(a)},  # ${passed(v)}`, ')'],
  },
  {
    name: 'in a comment inside the call, below the name argument',
    held: EVERY,
    lines: (v, a) => ['build(', `    ${written(a)},`, `    # ${passed(v)}`, ')'],
  },
  {
    name: 'in a comment inside the call, above the name argument',
    held: VALUE_FIRST,
    lines: (v, a) => ['build(', `    # ${passed(v)}`, `    ${written(a)},`, ')'],
  },
  {
    name: 'in a comment between the equals sign and the name',
    held: EVERY,
    lines: (v, a) => ['build(', `    ${a.left}=  # ${passed(v)}`, `    ${a.right},`, ')'],
  },
  {
    name: 'in a comment of a function above the one that holds the call',
    held: VALUE_FIRST,
    lines: (v, a) => ['def load():', `    # ${assigned(v)}`, '    pass', '', 'def report():', `    build(${written(a)})`],
  },
];

const NOT_CLOSED: Layout[] = [
  { name: 'below a call with no closing parenthesis', held: EVERY, lines: (v, a) => [`build(${written(a)}`, assigned(v)] },
  { name: 'above a call with no closing parenthesis', held: VALUE_FIRST, lines: (v, a) => [assigned(v), `build(${written(a)}`] },
  {
    name: 'as the last argument of a call with no closing parenthesis',
    held: EVERY,
    lines: (v, a) => ['import http', `build(${written(a)}, ${passed(v)}`],
  },
  {
    name: 'in a call of its own with no closing parenthesis, below the call',
    held: EVERY,
    lines: (v, a) => [`build(${written(a)})`, `connect(${passed(v)}`],
  },
  {
    name: 'in a string with no closing quote, below the call',
    held: EVERY,
    lines: (v, a) => [`build(${written(a)})`, `${v.key} = "${v.text}`],
  },
  {
    name: 'in a string with no closing quote, above the call',
    held: VALUE_FIRST,
    lines: (v, a) => [`${v.key} = "${v.text}`, `build(${written(a)})`],
  },
  {
    name: 'below the call, both below an unclosed triple quote',
    held: EVERY,
    lines: (v, a) => ['note = """', `build(${written(a)})`, assigned(v)],
  },
  {
    name: 'below an unclosed triple quote that stands below the call',
    held: EVERY,
    lines: (v, a) => [`build(${written(a)})`, 'note = """', assigned(v)],
  },
  {
    name: 'above an unclosed triple quote that stands above the call',
    held: VALUE_FIRST,
    lines: (v, a) => [assigned(v), 'note = """', `build(${written(a)})`],
  },
  {
    name: 'below the call, both below a string with no closing quote on its line',
    held: EVERY,
    lines: (v, a) => ['note = "a', `build(${written(a)})`, assigned(v)],
  },
  {
    name: 'below the call, both below a closing bracket with no opening one',
    held: EVERY,
    lines: (v, a) => ['note = ]', `build(${written(a)})`, assigned(v)],
  },
  {
    name: 'below the call, both below a parenthesis closed by a bracket',
    held: EVERY,
    lines: (v, a) => ['note = (1]', `build(${written(a)})`, assigned(v)],
  },
  { name: 'below a call closed by a bracket', held: EVERY, lines: (v, a) => [`build(${written(a)}]`, assigned(v)] },
  {
    name: 'below the call, both below a bracket that is not closed',
    held: EVERY,
    lines: (v, a) => ['note = [', `build(${written(a)})`, assigned(v)],
  },
];

const BLOCKS: Array<[string, Layout[]]> = [
  ['the value in a comment', IN_A_COMMENT],
  ['a file whose strings or brackets do not close', NOT_CLOSED],
];

describe(`a quoted value beside a Python keyword argument that passes a name is reported (seed ${SEED})`, () => {
  describe('the place of the value against the call', () => {
    for (const place of PLACES) {
      for (const argument of NAME_ARGUMENTS) {
        for (const value of place.held[argument.kind]) {
          for (const several of [false, true]) {
            const lines = place.lines(value, written(argument), several);
            const rows = rowsFor(lines, value, argument);
            const layout = several ? 'the call over several lines' : 'the call on one line';
            it(`${value.name} ${place.name}, beside ${argument.name}, ${layout}: ${titleOf(rows)}`, async () => {
              await expectRows(lines, rows);
            }, 120_000);
          }
        }
      }
    }
  });

  for (const [block, layouts] of BLOCKS) {
    describe(block, () => {
      for (const layout of layouts) {
        for (const argument of NAME_ARGUMENTS) {
          for (const value of layout.held[argument.kind]) {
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
});
