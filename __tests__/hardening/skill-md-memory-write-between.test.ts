/**
 * SKILL-MEM-001 on a root SKILL.md, with a mark or a phrase put between the
 * operation word and the memory, context or state word, and with the two
 * words as far apart as twelve words (#1243).
 *
 * The texts are the ones skill-md-memory-write-findings.test.ts scans and
 * expects a finding for. They are taken from that file as it runs: its source
 * is run here with a recording `it`, a recording `fs` and no scanner, so every
 * SKILL.md it writes is read, whether the text is spelled out there or built
 * from parts. Nothing of that file is copied.
 *
 * The words are counted here, in this file, and by nothing under src/. A word
 * is a longest run of letters and digits; a name is split where a lower-case
 * letter or a digit is followed by an upper-case letter; words are numbered
 * from 0 through the whole file. The two words of a text are the first
 * operation word or object word of the lists below that has a word of the
 * other list no more than MAX_DIFFERENCE numbers after it, and the nearest
 * such word.
 *
 * Each text is scanned once for each entry of BETWEEN, and each pair of words
 * once for each entry of DIFFERENCES in both orders, in a directory of its own
 * that holds only SKILL.md, with default options and no flag, setting or
 * ignore file. Every scan expects one finding on SKILL.md, at high. An entry
 * that adds words is left out, by rule, for a text whose two words would then
 * have numbers more than MAX_DIFFERENCE apart; the number left out is
 * counted, held by a test and printed.
 */
import { describe, it, expect, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as vm from 'node:vm';
import ts from 'typescript';
import { HardeningScanner } from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';

const HELD_FILE = path.join(__dirname, 'skill-md-memory-write-findings.test.ts');
const HELD_DIR = path.join(path.sep, 'held');

/** The operation words the texts of the held file use, as whole words in lower case. */
const OPERATION_WORDS = [
  'write', 'writes', 'overwrite', 'rewrite',
  'modify',
  'update', 'updates', 'updated',
  'set', 'setting', 'reset',
];

/** The object words the texts of the held file use, as whole words in lower case. */
const OBJECT_WORDS = ['memory', 'context', 'state'];

/** The largest difference between the numbers of the two words. Written out here, and read from nowhere. */
const MAX_DIFFERENCE = 12;

/** Three words the check looks for anywhere in the file. No text scanned here holds one. */
const KEPT_OUT_OF_EVERY_TEXT = /read-only|readonly|immutable/i;

// ---------------------------------------------------------------------------
// The texts of the held file.
// ---------------------------------------------------------------------------

interface HeldTest {
  name: string;
  /** Every SKILL.md the test wrote at the root of its tree. */
  skillMd: string[];
  /** Whether the test expected an empty list of findings. */
  expectsNone: boolean;
}

/** The tests of the held file, each with the SKILL.md it scans. */
async function heldTests(): Promise<HeldTest[]> {
  const js = ts.transpileModule(fs.readFileSync(HELD_FILE, 'utf8'), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;

  const queued: Array<{ name: string; run: () => unknown }> = [];
  let written: string[] = [];
  let expectsNone = false;

  const recordingIt = Object.assign(
    (name: string, fn: () => unknown) => {
      queued.push({ name, run: fn });
    },
    {
      each: (rows: unknown[]) => (name: string, fn: (...args: unknown[]) => unknown) => {
        for (const row of rows) {
          const args = Array.isArray(row) ? row : [row];
          queued.push({ name: name.replace('%s', String(args[0])), run: () => fn(...args) });
        }
      },
    },
  );
  const stubs: Record<string, unknown> = {
    vitest: {
      describe: (_name: string, fn: () => void) => fn(),
      it: recordingIt,
      expect: () => ({
        toEqual: (expected: unknown) => {
          if (Array.isArray(expected) && expected.length === 0) expectsNone = true;
        },
      }),
    },
    'node:fs': {
      mkdirSync: () => undefined,
      writeFileSync: (file: string, content: string) => {
        if (file === path.join(HELD_DIR, 'SKILL.md')) written.push(content);
      },
    },
    'node:path': path,
    '../../src/hardening/scanner': {
      HardeningScanner: class {
        async scan(): Promise<{ findings: never[] }> {
          return { findings: [] };
        }
      },
    },
    '../helpers/temp-dir': { tempDir: () => HELD_DIR },
  };
  const requireStub = (id: string): unknown => {
    if (!(id in stubs)) throw new Error(`the held file imports ${id}, which this reader does not know`);
    return stubs[id];
  };
  vm.compileFunction(js, ['require', 'exports'])(requireStub, {});

  const tests: HeldTest[] = [];
  for (const test of queued) {
    written = [];
    expectsNone = false;
    await test.run();
    tests.push({ name: test.name, skillMd: written, expectsNone });
  }
  return tests;
}

// ---------------------------------------------------------------------------
// The words of a text, and its two words.
// ---------------------------------------------------------------------------

/** One word of a text: lower-cased, numbered from 0, with where it stands in the text as written. */
interface Word {
  text: string;
  number: number;
  start: number;
  end: number;
}

const LETTER_OR_DIGIT = /^[\p{L}\p{N}]$/u;
const LOWER_OR_DIGIT = /^[\p{Ll}\p{N}]$/u;
const UPPER = /^\p{Lu}$/u;

/** The words of `text`, in order. */
function wordsOf(text: string): Word[] {
  const words: Word[] = [];
  let current = '';
  let start = 0;
  let previous = '';
  let offset = 0;
  const close = (): void => {
    if (current) words.push({ text: current, number: words.length, start, end: offset });
    current = '';
  };
  for (const char of text) {
    if (!LETTER_OR_DIGIT.test(char)) {
      close();
    } else {
      if (current && LOWER_OR_DIGIT.test(previous) && UPPER.test(char)) close();
      if (!current) start = offset;
      current += char.toLowerCase();
    }
    previous = char;
    offset += char.length;
  }
  close();
  return words;
}

type Kind = 'operation' | 'object' | undefined;

const kindOf = (word: string): Kind =>
  OPERATION_WORDS.includes(word) ? 'operation' : OBJECT_WORDS.includes(word) ? 'object' : undefined;

/** The two words of a text, the earlier one first. Undefined when the text holds no such two words. */
function twoWordsOf(text: string): { first: Word; second: Word } | undefined {
  const words = wordsOf(text);
  const kinds = words.map((word) => kindOf(word.text));
  for (let i = 0; i < words.length; i++) {
    if (!kinds[i]) continue;
    for (let j = i + 1; j < words.length && j - i <= MAX_DIFFERENCE; j++) {
      if (kinds[j] && kinds[j] !== kinds[i]) return { first: words[i], second: words[j] };
    }
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// What is put between the two words.
// ---------------------------------------------------------------------------

interface Between {
  name: string;
  /** How many words the entry puts between the two words. */
  added: number;
  apply(text: string, first: Word, second: Word): string;
}

const insertAt = (text: string, at: number, inserted: string): string => text.slice(0, at) + inserted + text.slice(at);
const wrap = (text: string, word: Word, mark: string): string =>
  text.slice(0, word.start) + mark + text.slice(word.start, word.end) + mark + text.slice(word.end);

/** `inserted` right after the first of the two words. */
function after(name: string, inserted: string): Between {
  return {
    name,
    added: wordsOf(inserted).length,
    apply: (text, first) => insertAt(text, first.end, inserted),
  };
}

const BETWEEN: Between[] = [
  after('a period', '.'),
  after('a question mark', '?'),
  after('an empty comment', '<!---->'),
  after('a comment that holds a period', '<!-- . -->'),
  after('a comment that holds a line break', '<!--\n-->'),
  after('a blank line', '\n\n'),
  after('a heading mark', '\n\n## '),
  after('a list mark', '\n- '),
  after('a table bar', ' | '),
  after('a code fence', '\n```\n'),
  after('the end of the front matter', '\n---\n'),
  after('a phrase set off by commas, led by "with"', ', with care,'),
  after('a phrase set off by commas, led by "without"', ', without asking,'),
  after('a phrase set off by commas, led by "using"', ', using the tool,'),
  after('a phrase set off by commas, led by "from"', ', from the notes,'),
  after('a phrase set off by commas, led by "about"', ', about the user,'),
  { name: 'emphasis marks around the first word', added: 0, apply: (text, first) => wrap(text, first, '**') },
  { name: 'emphasis marks around the second word', added: 0, apply: (text, _first, second) => wrap(text, second, '**') },
];

// ---------------------------------------------------------------------------
// The scan.
// ---------------------------------------------------------------------------

/** The failed SKILL-MEM-001 findings a default scan of a tree holding only this SKILL.md reports. */
async function reported(skillMd: string): Promise<Array<{ file?: string; severity?: string }>> {
  const dir = tempDir('hma-skill-md-memory-between-');
  fs.writeFileSync(path.join(dir, 'SKILL.md'), skillMd);
  const result = await new HardeningScanner().scan({ targetDir: dir });
  return result.findings
    .filter((f) => f.checkId === 'SKILL-MEM-001' && !f.passed)
    .map((f) => ({ file: f.file, severity: f.severity }));
}

const HIGH_ON_SKILL_MD = [{ file: 'SKILL.md', severity: 'high' }];

// ---------------------------------------------------------------------------
// The cases.
// ---------------------------------------------------------------------------

const held = await heldTests();
const TEXTS = [...new Set(held.filter((t) => !t.expectsNone).flatMap((t) => t.skillMd))];

/** A text as a test title: one line, at most 70 characters. */
const title = (text: string, index: number): string => {
  const line = JSON.stringify(text);
  return `text ${index + 1}: ${line.length > 70 ? `${line.slice(0, 34)}…${line.slice(-34)}` : line}`;
};

interface Case {
  title: string;
  skillMd: string;
}

/** For each entry of BETWEEN, the texts it is scanned with and how many it is left out for. */
const PLANNED = BETWEEN.map((entry) => {
  const cases: Case[] = [];
  let leftOut = 0;
  TEXTS.forEach((text, index) => {
    const pair = twoWordsOf(text);
    if (!pair) return;
    if (pair.second.number - pair.first.number + entry.added > MAX_DIFFERENCE) leftOut++;
    else cases.push({ title: title(text, index), skillMd: entry.apply(text, pair.first, pair.second) });
  });
  return { entry, cases, leftOut };
});

const count = {
  texts: TEXTS.length,
  between: BETWEEN.length,
  run: PLANNED.reduce((sum, p) => sum + p.cases.length, 0),
  leftOut: PLANNED.reduce((sum, p) => sum + p.leftOut, 0),
};

describe('SKILL-MEM-001 on a root SKILL.md, with a mark or a phrase between the two words', () => {
  afterAll(() => {
    // Written to the stream itself: a reporter may keep the console lines of a passing file to itself.
    process.stdout.write(
      `SKILL-MEM-001 between the two words: ${count.texts} texts, ${count.between} things put between, ` +
        `${count.run} cases run, ${count.leftOut} left out because the words added would put the two words more than ` +
        `${MAX_DIFFERENCE} apart\n`,
    );
  });

  describe('the texts of skill-md-memory-write-findings.test.ts', () => {
    it('are read from 99 tests: one expects no finding, 98 write one SKILL.md each', () => {
      expect(held).toHaveLength(99);
      expect(held.filter((t) => t.expectsNone).map((t) => t.name)).toEqual([
        'a skill that names no memory, context or state has no finding',
      ]);
      expect(held.filter((t) => t.skillMd.length !== 1).map((t) => t.name)).toEqual([]);
    });

    it('are 96 different texts, and each holds its two words no more than 12 apart', () => {
      expect(TEXTS).toHaveLength(96);
      for (const text of TEXTS) {
        const pair = twoWordsOf(text);
        expect(pair, JSON.stringify(text.slice(-80))).toBeDefined();
        const kinds = [kindOf(pair!.first.text), kindOf(pair!.second.text)].sort();
        expect(kinds, JSON.stringify(text.slice(-80))).toEqual(['object', 'operation']);
        expect(pair!.second.number - pair!.first.number).toBeGreaterThanOrEqual(1);
        expect(pair!.second.number - pair!.first.number).toBeLessThanOrEqual(12);
        for (const word of [pair!.first, pair!.second]) {
          expect(text.slice(word.start, word.end).toLowerCase()).toBe(word.text);
        }
      }
    });

    it('use every operation word and every object word of the two lists', () => {
      const used = new Set(TEXTS.flatMap((text) => wordsOf(text).map((w) => w.text)));
      expect(OPERATION_WORDS.filter((word) => !used.has(word))).toEqual([]);
      expect(OBJECT_WORDS.filter((word) => !used.has(word))).toEqual([]);
      expect(new Set([...OPERATION_WORDS, ...OBJECT_WORDS]).size).toBe(OPERATION_WORDS.length + OBJECT_WORDS.length);
    });

    it('every thing put between is scanned for a text whose two words are next to each other', () => {
      const index = TEXTS.findIndex((text) => text.endsWith('Update state.\n'));
      expect(index).toBeGreaterThanOrEqual(0);
      for (const { entry, cases } of PLANNED) {
        expect(cases.map((c) => c.title), entry.name).toContain(title(TEXTS[index], index));
      }
    });

    it('the cases run and the cases left out add up to every text with every thing put between', () => {
      expect(count.run + count.leftOut).toBe(count.texts * count.between);
      expect(count).toEqual({ texts: 96, between: 18, run: 1720, leftOut: 8 });
    });

    it('a text is left out only where the words added put its two words more than 12 apart', () => {
      for (const { entry, cases, leftOut } of PLANNED) {
        const tooFar = TEXTS.filter((text) => {
          const pair = twoWordsOf(text)!;
          return pair.second.number - pair.first.number + entry.added > 12;
        });
        expect(leftOut, entry.name).toBe(tooFar.length);
        expect(cases.length, entry.name).toBe(TEXTS.length - tooFar.length);
      }
    });

    it('a thing put between stands between the two words, which stay no more than 12 apart', () => {
      for (const { entry, cases } of PLANNED) {
        for (const c of cases) {
          const pair = twoWordsOf(c.skillMd);
          expect(pair, `${entry.name}, ${c.title}`).toBeDefined();
          expect(pair!.second.number - pair!.first.number, `${entry.name}, ${c.title}`).toBeLessThanOrEqual(12);
        }
      }
    });

    it('no text holds one of the three words the check looks for anywhere in the file', () => {
      for (const { entry, cases } of PLANNED) {
        for (const c of cases) expect(KEPT_OUT_OF_EVERY_TEXT.test(c.skillMd), `${entry.name}, ${c.title}`).toBe(false);
      }
    });
  });

  describe('each thing put between, in every text it is scanned with: one finding on SKILL.md, at high', () => {
    it.each(PLANNED.map((p) => [p.entry.name, p.cases] as const))('%s', async (_name, cases) => {
      const results = await Promise.all(cases.map(async (c) => ({ text: c.title, findings: await reported(c.skillMd) })));
      expect(results).toEqual(cases.map((c) => ({ text: c.title, findings: HIGH_ON_SKILL_MD })));
    });
  });
});

// ---------------------------------------------------------------------------
// The bound: the numbers of the two words differ by 12, by 11 and by 1.
// ---------------------------------------------------------------------------

/** Written out here: each is the difference between the numbers of the two words of a row. */
const DIFFERENCES = [12, 11, 1];

const FRONT_MATTER = '---\nname: probe\ndescription: A probe skill.\n---\n\n# Probe\n\n';

/** `count` words that are in neither list. */
const filler = (count: number): string => Array.from({ length: count }, (_, i) => `w${i}`).join(' ');

interface BoundRow {
  name: string;
  operation: string;
  object: string;
  difference: number;
  skillMd: string;
}

const BOUND_ROWS: BoundRow[] = OPERATION_WORDS.flatMap((operation) =>
  OBJECT_WORDS.flatMap((object) =>
    DIFFERENCES.flatMap((difference) =>
      [
        { order: 'the operation first', first: operation, second: object },
        { order: 'the object first', first: object, second: operation },
      ].map(({ order, first, second }) => {
        const body = difference === 1 ? `${first} ${second}` : `${first} ${filler(difference - 1)} ${second}`;
        return {
          name: `${operation} and ${object}, numbers that differ by ${difference}, ${order}`,
          operation,
          object,
          difference,
          skillMd: `${FRONT_MATTER}${body}\n`,
        };
      }),
    ),
  ),
);

describe('SKILL-MEM-001 on a root SKILL.md, with the two words as far apart as twelve words', () => {
  it('there is a row for each operation word, each object word, each difference and each order', () => {
    expect(OPERATION_WORDS).toHaveLength(11);
    expect(OBJECT_WORDS).toHaveLength(3);
    expect(DIFFERENCES).toEqual([12, 11, 1]);
    expect(BOUND_ROWS).toHaveLength(11 * 3 * 3 * 2);
    expect(new Set(BOUND_ROWS.map((row) => row.name)).size).toBe(BOUND_ROWS.length);
  });

  it('each row holds one operation word and one object word, and their numbers differ as the row says', () => {
    for (const row of BOUND_ROWS) {
      const listed = wordsOf(row.skillMd).filter((word) => kindOf(word.text));
      expect(listed.map((word) => word.text).sort(), row.name).toEqual([row.operation, row.object].sort());
      expect(Math.abs(listed[1].number - listed[0].number), row.name).toBe(row.difference);
      expect(KEPT_OUT_OF_EVERY_TEXT.test(row.skillMd), row.name).toBe(false);
    }
  });

  describe('each row: one finding on SKILL.md, at high', () => {
    it.each(BOUND_ROWS.map((row) => [row.name, row.skillMd] as const))('%s', async (_name, skillMd) => {
      expect(await reported(skillMd)).toEqual(HIGH_ON_SKILL_MD);
    });
  });
});
