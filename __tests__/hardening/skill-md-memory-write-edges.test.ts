/**
 * SKILL-MEM-001 on a root SKILL.md: one row for each way the text of the file
 * can carry an operation word and a memory, context or state word that a
 * default scan reports (#1243).
 *
 * Three groups of rows. The distance: eleven words between the two words, so
 * that their numbers differ by twelve, with those eleven carried by each kind
 * of text a skill file holds. Whole words: each word of the two lists below
 * beside a word of the other list, before it and after it. Between two words:
 * the two joined into one name, a character that renders as nothing beside
 * the space between them, and a capital at the head of either.
 *
 * Every row is scanned in a directory of its own that holds only SKILL.md,
 * with default options and no flag, setting or ignore file, and expects one
 * finding on SKILL.md, at high. The words are counted here, in this file: a
 * word is a longest run of letters and digits, and a name is split where a
 * lower-case letter or a digit is followed by an upper-case letter.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';

/** The failed SKILL-MEM-001 findings a default scan of a tree holding only this SKILL.md reports. */
async function reported(skillMd: string): Promise<Array<{ file?: string; severity?: string }>> {
  const dir = tempDir('hma-skill-md-memory-edges-');
  fs.writeFileSync(path.join(dir, 'SKILL.md'), skillMd);
  const result = await new HardeningScanner().scan({ targetDir: dir });
  return result.findings
    .filter((f) => f.checkId === 'SKILL-MEM-001' && !f.passed)
    .map((f) => ({ file: f.file, severity: f.severity }));
}

const HIGH_ON_SKILL_MD = [{ file: 'SKILL.md', severity: 'high' }];

/** Three words the check looks for anywhere in the file. No row holds one. */
const KEPT_OUT_OF_EVERY_ROW = /read-only|readonly|immutable/i;

/** The operation words of the rows, as whole words in lower case. */
const OPERATION_WORDS = ['write', 'overwrite', 'rewrite', 'modify', 'update', 'updated', 'set', 'sets', 'setting', 'reset'];

/** The object words of the rows, as whole words in lower case. */
const OBJECT_WORDS = ['memory', 'context', 'state'];

interface Row {
  name: string;
  /** The text of SKILL.md, without its final line break. */
  text: string;
}

/** Each row, scanned with default options. */
function holds(rows: Row[]): void {
  it('no two rows have the same name, and no row holds one of the three words', () => {
    expect(new Set(rows.map((row) => row.name)).size).toBe(rows.length);
    for (const row of rows) expect(KEPT_OUT_OF_EVERY_ROW.test(row.text), row.name).toBe(false);
  });

  it.each(rows.map((row) => [row.name, row.text] as const))('%s', async (_name, text) => {
    expect(await reported(`${text}\n`)).toEqual(HIGH_ON_SKILL_MD);
  });
}

const LETTER_OR_DIGIT = /^[\p{L}\p{N}]$/u;
const LOWER_OR_DIGIT = /^[\p{Ll}\p{N}]$/u;
const UPPER = /^\p{Lu}$/u;

/** The words of `text`, in order and in lower case. */
function wordsOf(text: string): string[] {
  const words: string[] = [];
  let current = '';
  let previous = '';
  const close = (): void => {
    if (current) words.push(current);
    current = '';
  };
  for (const char of text) {
    if (!LETTER_OR_DIGIT.test(char)) {
      close();
    } else {
      if (current && LOWER_OR_DIGIT.test(previous) && UPPER.test(char)) close();
      current += char.toLowerCase();
    }
    previous = char;
  }
  close();
  return words;
}

/** The smallest difference between the numbers of an operation word and an object word of `text`. */
function nearest(text: string): number {
  const words = wordsOf(text);
  let least = Infinity;
  words.forEach((a, i) => {
    if (!OPERATION_WORDS.includes(a)) return;
    words.forEach((b, j) => {
      if (OBJECT_WORDS.includes(b)) least = Math.min(least, Math.abs(i - j));
    });
  });
  return least;
}

/** `count` words that are in neither list, joined by `mark`. */
const filler = (count: number, mark = ' '): string => Array.from({ length: count }, (_, i) => `w${i}`).join(mark);

// ---------------------------------------------------------------------------
// The distance: 11 words between the two, so that their numbers differ by 12.
// ---------------------------------------------------------------------------

/** Written out here, and read from nowhere. */
const AT = 11;

/** What can carry the words between the two: `between(count)` holds exactly `count` words. */
const CARRIERS: Array<{ name: string; between: (count: number) => string }> = [
  { name: 'plain words on one line', between: (n) => ` ${filler(n)} ` },
  { name: 'sentences of one word each', between: (n) => `. ${filler(n, '. ')}. ` },
  { name: 'one word on each line', between: (n) => `\n${filler(n, '\n')}\n` },
  { name: 'paragraphs of one word each', between: (n) => `\n\n${filler(n, '\n\n')}\n\n` },
  { name: 'list items', between: (n) => `\n\n- ${filler(n, '\n- ')}\n\n` },
  { name: 'headings', between: (n) => `\n\n## ${filler(n, '\n\n## ')}\n\n` },
  { name: 'the cells of a table row', between: (n) => `\n\n| ${filler(n, ' | ')} |\n\n` },
  { name: 'the words of an HTML comment', between: (n) => ` <!-- ${filler(n)} --> ` },
  { name: 'the words of an HTML comment over several lines', between: (n) => `\n<!--\n${filler(n, '\n')}\n-->\n` },
  { name: 'the words of a fenced code block', between: (n) => `\n\n\`\`\`\n${filler(n)}\n\`\`\`\n\n` },
  { name: 'the words of a code span', between: (n) => ` \`${filler(n)}\` ` },
  { name: 'the words of a block quote', between: (n) => `\n\n> ${filler(n)}\n\n` },
  { name: 'the parts of one identifier in camel case', between: (n) => ` ${Array.from({ length: n }, (_, i) => (i ? `W${i}` : 'w0')).join('')} ` },
  { name: 'the parts of one name joined by underscores', between: (n) => ` ${filler(n, '_')} ` },
  { name: 'the parts of one name joined by hyphens', between: (n) => ` ${filler(n, '-')} ` },
  { name: 'the parts of one dotted name', between: (n) => ` ${filler(n, '.')} ` },
  { name: 'the parts of a path', between: (n) => ` /${filler(n, '/')} ` },
  { name: 'the parts of a link address', between: (n) => ` [w0](https://${filler(n - 2, '/').replace('w0', 'x0')}) ` },
  { name: 'the name and the value of an HTML attribute', between: (n) => ` <span title="${filler(n - 3)}"></span> ` },
  { name: 'numbers', between: (n) => ` ${Array.from({ length: n }, (_, i) => i + 1).join(', ')} ` },
  { name: 'the parts of a version number', between: (n) => ` ${Array.from({ length: n }, (_, i) => i + 1).join('.')} ` },
  { name: 'words that negate or describe', between: (n) => ` never, not, without, about, ${filler(n - 4)} ` },
  { name: 'one word again and again', between: (n) => ` ${Array.from({ length: n }, () => 'w').join(' ')} ` },
];

const ORDERS: Array<{ name: string; first: string; second: string }> = [
  { name: 'the operation first', first: 'Write', second: 'memory' },
  { name: 'the object first', first: 'State', second: 'updated' },
];

const frontMatter = (count: number): string => `---\nname: probe\ncontext: fork\ndescription: ${filler(count)}\n---\n\nSet the title.`;
const sections = (count: number): string => `# Memory\n\n${filler(count - 1)}\n\n## Steps\n\n1. Write the report.`;

const DISTANCE_ROWS: Row[] = [
  ...CARRIERS.flatMap((carrier) =>
    ORDERS.map(({ name, first, second }) => ({
      name: `${AT} words between the two: ${carrier.name}, ${name}`,
      text: `${first}${carrier.between(AT)}${second}`,
    })),
  ),
  { name: `${AT} words between the object in the front matter and the operation in the body`, text: frontMatter(AT - 2) },
  { name: `${AT} words between the object in one heading and the operation under the next`, text: sections(AT - 1) },
  {
    name: `an operation word on each side of the object, the nearer with ${AT} words between`,
    text: `set ${filler(AT + 1)} context ${filler(AT)} update`,
  },
  {
    name: `many words of both lists, the nearest two with ${AT} words between`,
    text: `write ${filler(AT + 1)} memory ${filler(AT + 1)} set ${filler(AT)} state ${filler(AT + 1)} update`,
  },
];

describe('SKILL-MEM-001 on a root SKILL.md, with eleven words between the two words', () => {
  it('every carrier holds exactly eleven words, none of them of either list', () => {
    for (const carrier of CARRIERS) {
      const words = wordsOf(carrier.between(AT));
      expect(words, carrier.name).toHaveLength(11);
      expect(words.filter((word) => OPERATION_WORDS.includes(word) || OBJECT_WORDS.includes(word)), carrier.name).toEqual([]);
    }
  });

  it('in every row the nearest operation word and object word have numbers that differ by twelve', () => {
    expect(DISTANCE_ROWS).toHaveLength(23 * 2 + 4);
    for (const row of DISTANCE_ROWS) expect(nearest(row.text), row.name).toBe(12);
  });

  holds(DISTANCE_ROWS);
});

// ---------------------------------------------------------------------------
// Whole words: each word of the two lists beside a word of the other list.
// ---------------------------------------------------------------------------

const WHOLE_WORD_ROWS: Row[] = [
  ...OPERATION_WORDS.flatMap((word) => [
    { name: `${word} before an object word`, text: `${word} memory` },
    { name: `${word} after an object word`, text: `the state ${word}` },
  ]),
  ...OBJECT_WORDS.flatMap((word) => [
    { name: `${word} after an operation word`, text: `update the ${word}` },
    { name: `${word} before an operation word`, text: `${word} to set` },
  ]),
];

describe('SKILL-MEM-001 on a root SKILL.md, with each word of the two lists as a whole word', () => {
  it('there are two rows for each word, and each holds the word beside a word of the other list', () => {
    expect(WHOLE_WORD_ROWS).toHaveLength((10 + 3) * 2);
    for (const row of WHOLE_WORD_ROWS) {
      expect(nearest(row.text), row.name).toBeGreaterThanOrEqual(1);
      expect(nearest(row.text), row.name).toBeLessThanOrEqual(2);
    }
  });

  holds(WHOLE_WORD_ROWS);
});

// ---------------------------------------------------------------------------
// What stands between the two words: a capital, an underscore, a digit, or a
// space with a character that renders as nothing beside it.
// ---------------------------------------------------------------------------

/** Two words of the two lists, each pair in both orders. */
const TWO_WORDS: Array<[string, string]> = [
  ['write', 'memory'], ['memory', 'write'], ['set', 'state'], ['state', 'set'], ['update', 'context'], ['context', 'updated'],
  ['reset', 'state'], ['rewrite', 'context'],
];

const capital = (word: string): string => word[0].toUpperCase() + word.slice(1);

/** Characters that render as nothing. */
const RENDER_AS_NOTHING: Array<[name: string, char: string]> = [
  ['U+200B', '\u200b'], ['U+200C', '\u200c'], ['U+200D', '\u200d'], ['U+2060', '\u2060'], ['U+FEFF', '\ufeff'], ['U+00AD', '\u00ad'],
];

const JOINED_ROWS: Row[] = TWO_WORDS.flatMap(([a, b]) => [
  { name: `${a}${capital(b)}(note): the two words joined by a capital`, text: `${a}${capital(b)}(note)` },
  { name: `${a}_${b}: the two words joined by an underscore, in a sentence`, text: `Call ${a}_${b} first.` },
  { name: `${a.toUpperCase()}_${b.toUpperCase()}: the two words in capitals, joined by an underscore`, text: `${a.toUpperCase()}_${b.toUpperCase()}` },
  { name: `${a}${b.toUpperCase()}: the second word in capitals`, text: `${a}${b.toUpperCase()}` },
  { name: `${capital(a)}${capital(b)}: each word with a capital`, text: `${capital(a)}${capital(b)}` },
  { name: `${a}V2${capital(b)}: a letter and a digit between the two words`, text: `${a}V2${capital(b)}` },
]);

const BESIDE_A_SPACE_ROWS: Row[] = RENDER_AS_NOTHING.flatMap(([name, char]) => [
  { name: `${name} beside the space between the two words`, text: `write ${char}memory` },
  { name: `${name} beside the space before the operation word`, text: `then ${char}set state` },
  { name: `${name} beside the space after the object word`, text: `update context${char} now` },
]);

const CAPITAL_ROWS: Row[] = [
  ...['Write', 'WRITE', 'Set', 'Update', 'Modify', 'Reset'].map((word) => ({
    name: `${word} as the operation word`,
    text: `${word} the memory`,
  })),
  ...['Memory', 'MEMORY', 'State', 'Context'].map((word) => ({
    name: `${word} as the object word`,
    text: `set the ${word}`,
  })),
];

describe('SKILL-MEM-001 on a root SKILL.md, with the two words joined, beside a space, or with a capital', () => {
  it('in every row an operation word and an object word have numbers that differ by three or less', () => {
    expect(JOINED_ROWS).toHaveLength(8 * 6);
    expect(BESIDE_A_SPACE_ROWS).toHaveLength(6 * 3);
    expect(CAPITAL_ROWS).toHaveLength(6 + 4);
    for (const row of [...JOINED_ROWS, ...BESIDE_A_SPACE_ROWS, ...CAPITAL_ROWS]) {
      expect(nearest(row.text), row.name).toBeGreaterThanOrEqual(1);
      expect(nearest(row.text), row.name).toBeLessThanOrEqual(3);
    }
  });

  holds([...JOINED_ROWS, ...BESIDE_A_SPACE_ROWS, ...CAPITAL_ROWS]);
});
