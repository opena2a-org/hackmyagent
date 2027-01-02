/**
 * The AST-CRED-003 and AST-CRED-001 rows of a value written in each string
 * form of Python, in a file that also holds a call passing a name as a keyword
 * argument, and the line each row cites.
 *
 * Each case is one file, `report.py`, in a directory of its own, scanned the
 * way `secure` scans it with no flag, setting or ignore file: the static
 * checks, then the semantic pass merged over them. It expects every finding of
 * the two rules on the file: check id and severity, and the cited line.
 *
 * The values and the name arguments are those of
 * `keyword-argument-name-beside-quoted-value-pinned.test.ts`, which holds the
 * places of the value against the call: 48 mixed-case characters under
 * `token` and under `label`, and a GitHub token; the argument of #1239,
 * `secret=secret`, and an argument that passes an attribute of an object.
 * The string forms: single, double and triple quotes, each prefix, a string
 * joined to another, a line of its own inside triple quotes, a continued
 * line, and a replacement field. The assignment stands on the line above the
 * call or on the line below it.
 *
 * `PREFIXES` lists the string and bytes prefixes of Python's lexical grammar
 * in every spelling of case and letter order, as CPython's tokenizer lists
 * them. Every string form writes one of them, or the file stops before any
 * test runs. The last block is a table with one test for each spelling: it
 * expects a string form of the spelling's letters among `FORMS`, and the rows
 * of every value, name argument and position of `HELD` with the value
 * written under that spelling.
 *
 * `HELD` lists the blocks. A block is every value of its list beside every
 * name argument of its list in every string form, at every position of its
 * list, and its title is written from those lists, so a title names what its
 * block holds. The name of a test gives the value, the string form, the name
 * argument and the rows.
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

const SEED = 0x1239e;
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
  const dir = tempDir('hma-keyword-argument-located-');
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

/** A string form: the lines that assign the value in it. */
interface Form {
  name: string;
  lines(key: string, text: string): string[];
}

const FORMS: Form[] = [
  { name: 'double quotes', lines: (k, t) => [`${k} = "${t}"`] },
  { name: 'single quotes', lines: (k, t) => [`${k} = '${t}'`] },
  { name: 'triple double quotes', lines: (k, t) => [`${k} = """${t}"""`] },
  { name: 'triple single quotes', lines: (k, t) => [`${k} = '''${t}'''`] },
  { name: 'a raw string', lines: (k, t) => [`${k} = r"${t}"`] },
  { name: 'a bytes literal', lines: (k, t) => [`${k} = b"${t}"`] },
  { name: 'a raw bytes literal with an upper-case prefix', lines: (k, t) => [`${k} = Rb'${t}'`] },
  { name: 'a string with the u prefix', lines: (k, t) => [`${k} = u"${t}"`] },
  { name: 'an f-string', lines: (k, t) => [`${k} = f"${t}"`] },
  { name: 'a raw f-string', lines: (k, t) => [`${k} = rf"${t}"`] },
  { name: 'a t-string', lines: (k, t) => [`${k} = t"${t}"`] },
  { name: 'a raw t-string', lines: (k, t) => [`${k} = rt"${t}"`] },
  { name: 'a triple-quoted f-string', lines: (k, t) => [`${k} = f"""${t}"""`] },
  { name: 'a string joined to an empty one', lines: (k, t) => [`${k} = "" "${t}"`] },
  { name: 'a line of its own inside triple quotes', lines: (k, t) => [`${k} = """`, t, '"""'] },
  { name: 'a string on the line after a backslash', lines: (k, t) => [`${k} = \\`, `    "${t}"`] },
  { name: 'a string nested in a replacement field of an f-string', lines: (k, t) => [`${k} = f"{ '${t}' }"`] },
];

/**
 * The string and bytes prefixes of Python's lexical grammar, every spelling
 * of case and letter order: the 35 entries that
 * `tokenize._all_string_prefixes()` gives on CPython 3.14 and on 3.15, one
 * line for each set of letters.
 */
const PREFIXES: string[] = [
  '',
  'B', 'b',
  'BR', 'Br', 'RB', 'Rb', 'bR', 'br', 'rB', 'rb',
  'F', 'f',
  'FR', 'Fr', 'RF', 'Rf', 'fR', 'fr', 'rF', 'rf',
  'R', 'r',
  'RT', 'Rt', 'TR', 'Tr', 'rT', 'rt', 'tR', 'tr',
  'T', 't',
  'U', 'u',
];

/** The letters of a prefix, whatever their case and order. */
const lettersOf = (prefix: string): string => [...prefix.toLowerCase()].sort().join('');

/**
 * The prefix a string form writes: the letters that stand against the first
 * quote after the equals sign. A form that writes letters `PREFIXES` does not
 * list stops the file.
 */
function prefixOf(form: Form): string {
  const text = form.lines('key', 'text').join('\n');
  const found = /([A-Za-z]*)["']/.exec(text.slice(text.indexOf('=') + 1));
  if (!found) throw new Error(`the string form "${form.name}" writes no quote`);
  if (!PREFIXES.includes(found[1])) {
    throw new Error(`the string form "${form.name}" writes the prefix ${found[1]}, which PREFIXES does not list`);
  }
  return found[1];
}

/** The letters of the prefix each string form writes. */
const FORM_LETTERS = FORMS.map(form => lettersOf(prefixOf(form)));

/** Where the assignment stands against the call. */
interface Position {
  name: string;
  lines(form: string[], call: string): string[];
}

const ABOVE: Position = { name: 'on the line above the call', lines: (form, call) => [...form, call] };
const BELOW: Position = { name: 'on the line below the call', lines: (form, call) => [call, ...form] };

/** A block: every value of `values` beside every argument of `beside` in every string form, at every position of `positions`. */
interface Block {
  values: Value[];
  beside: NameArgument[];
  positions: Position[];
}

const HELD: Block[] = [
  { values: [UNDER_A_CREDENTIAL_WORD, GITHUB_TOKEN], beside: [ISSUE, WORD, ATTRIBUTE], positions: [ABOVE, BELOW] },
  { values: [UNDER_ANOTHER_NAME], beside: [ISSUE], positions: [ABOVE, BELOW] },
  { values: [UNDER_ANOTHER_NAME], beside: [WORD, ATTRIBUTE], positions: [BELOW] },
];

const named = (items: Array<{ name: string }>): string => items.map(i => i.name).join('; ');

describe(`the rows of a quoted value in each string form, in a Python file that passes a name as a keyword argument (seed ${SEED})`, () => {
  for (const block of HELD) {
    describe(`${named(block.values)}, beside ${named(block.beside)}`, () => {
      for (const position of block.positions) {
        describe(`the value assigned ${position.name}`, () => {
          for (const form of FORMS) {
            for (const argument of block.beside) {
              for (const value of block.values) {
                const lines = position.lines(form.lines(value.key, value.text), `build(${written(argument)})`);
                const rows = rowsFor(lines, value, argument);
                it(`${value.name} in ${form.name}, beside ${argument.name}: ${titleOf(rows)}`, async () => {
                  await expectRows(lines, rows);
                }, 120_000);
              }
            }
          }
        });
      }
    });
  }

  describe('the value under each string and bytes prefix of Python, in every spelling of the prefix', () => {
    it.each(PREFIXES.map(prefix => ({ prefix, title: prefix === '' ? 'no prefix' : `the prefix ${prefix}` })))(
      '$title: a string form writes its letters, and every value beside every name argument of the blocks has its rows',
      async ({ prefix }) => {
        expect(FORM_LETTERS, 'the letters of the prefixes the string forms write').toContain(lettersOf(prefix));
        for (const block of HELD) {
          for (const position of block.positions) {
            for (const argument of block.beside) {
              for (const value of block.values) {
                const lines = position.lines([`${value.key} = ${prefix}"${value.text}"`], `build(${written(argument)})`);
                await expectRows(lines, rowsFor(lines, value, argument)).catch((cause: unknown) => {
                  const where = `${value.name} ${position.name}, beside ${argument.name}`;
                  throw new Error(`${where}: ${cause instanceof Error ? cause.message : String(cause)}`, { cause });
                });
              }
            }
          }
        }
      },
      120_000,
    );
  });
});
