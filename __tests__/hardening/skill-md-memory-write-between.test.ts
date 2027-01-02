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
 * from 0 through the whole file. A pair of a text is an operation word and an
 * object word of the lists below, in either order, whose numbers differ by
 * MAX_DIFFERENCE or less. Every pair of a text is taken, not the first and
 * not the nearest, so the statement a text is held for is always one of them.
 *
 * Each entry of BETWEEN is scanned once for every pair of every text, put
 * between the two words of that pair, and once more for every text with more
 * than one pair, put between the two words of all its pairs at once. Each
 * pair of words of the two lists is scanned once for each entry of
 * DIFFERENCES in both orders. Every scan has a directory of its own that
 * holds only SKILL.md, with default options and no flag, setting or ignore
 * file, and expects one finding on SKILL.md, at high. An entry that adds
 * words is left out, by rule, where the two words would then have numbers
 * more than MAX_DIFFERENCE apart; the number left out is counted, held by a
 * test and printed.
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

/** The words of `text` that are in one of the two lists, in order. */
const listedWordsOf = (text: string): Word[] => wordsOf(text).filter((word) => kindOf(word.text));

/** An operation word and an object word of one text, the earlier one first, with where each stands among the listed words. */
interface Pair {
  first: Word;
  second: Word;
  firstListed: number;
  secondListed: number;
}

/**
 * Every pair of a text: each operation word with each object word, in either
 * order, whose numbers differ by MAX_DIFFERENCE or less. Not the first such
 * pair and not the nearest: all of them, so that no statement of the text is
 * passed over.
 */
function pairsOf(text: string): Pair[] {
  const listed = listedWordsOf(text);
  const pairs: Pair[] = [];
  for (let i = 0; i < listed.length; i++) {
    for (let j = i + 1; j < listed.length && listed[j].number - listed[i].number <= MAX_DIFFERENCE; j++) {
      if (kindOf(listed[j].text) !== kindOf(listed[i].text)) {
        pairs.push({ first: listed[i], second: listed[j], firstListed: i, secondListed: j });
      }
    }
  }
  return pairs;
}

const differenceOf = (pair: Pair): number => pair.second.number - pair.first.number;

// ---------------------------------------------------------------------------
// What is put between the two words of a pair.
// ---------------------------------------------------------------------------

interface Between {
  name: string;
  /** How many words the entry puts between the two words of one pair. */
  added: number;
  /** The text with the entry put between the two words of each of `pairs`. */
  apply(text: string, pairs: Pair[]): string;
  /** Whether the entry stands between `first` and `second`, two words of `text` as the words of this file read it. */
  stands(text: string, first: Word, second: Word): boolean;
}

/** `text` with `inserted` at each of `offsets`. */
function insertAt(text: string, offsets: number[], inserted: string): string {
  let out = text;
  for (const at of [...new Set(offsets)].sort((x, y) => y - x)) out = out.slice(0, at) + inserted + out.slice(at);
  return out;
}

/** `text` with `mark` before and after each of `words`. */
const wrap = (text: string, words: Word[], mark: string): string =>
  insertAt(text, words.flatMap((word) => [word.start, word.end]), mark);

/** Whether `mark` stands right before and right after `word` in `text`. */
const wrapped = (text: string, word: Word, mark: string): boolean =>
  text.slice(word.start - mark.length, word.start) === mark && text.slice(word.end, word.end + mark.length) === mark;

/** `inserted` right after the first word of a pair. */
function after(name: string, inserted: string): Between {
  return {
    name,
    added: wordsOf(inserted).length,
    apply: (text, pairs) => insertAt(text, pairs.map((pair) => pair.first.end), inserted),
    stands: (text, first, second) => text.slice(first.end, second.start).startsWith(inserted),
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
  {
    name: 'emphasis marks around the first word',
    added: 0,
    apply: (text, pairs) => wrap(text, pairs.map((pair) => pair.first), '**'),
    stands: (text, first) => wrapped(text, first, '**'),
  },
  {
    name: 'emphasis marks around the second word',
    added: 0,
    apply: (text, pairs) => wrap(text, pairs.map((pair) => pair.second), '**'),
    stands: (text, _first, second) => wrapped(text, second, '**'),
  },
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

/** How many scans run at one time. */
const AT_ONE_TIME = 48;

interface Case {
  title: string;
  /** The text as the held file scans it. */
  text: string;
  /** The pairs the entry is put between: one, or every pair of the text. */
  pairs: Pair[];
  skillMd: string;
}

/** Each case scanned, with what the scan reported. */
async function scanned(cases: Case[]): Promise<Array<{ text: string; findings: Array<{ file?: string; severity?: string }> }>> {
  const results: Array<{ text: string; findings: Array<{ file?: string; severity?: string }> }> = [];
  for (let i = 0; i < cases.length; i += AT_ONE_TIME) {
    const batch = cases.slice(i, i + AT_ONE_TIME);
    results.push(...(await Promise.all(batch.map(async (c) => ({ text: c.title, findings: await reported(c.skillMd) })))));
  }
  return results;
}

// ---------------------------------------------------------------------------
// The cases.
// ---------------------------------------------------------------------------

const held = await heldTests();
const TEXTS = [...new Set(held.filter((t) => !t.expectsNone).flatMap((t) => t.skillMd))];

/** The pairs of each text, in the order of TEXTS. */
const PAIRS = TEXTS.map((text) => pairsOf(text));

/** The texts with more than one pair, by their place in TEXTS. */
const WITH_SEVERAL_PAIRS = TEXTS.map((_text, index) => index).filter((index) => PAIRS[index].length > 1);

/** A text as a test title: one line, at most 70 characters. */
const title = (text: string, index: number): string => {
  const line = JSON.stringify(text);
  return `text ${index + 1}: ${line.length > 70 ? `${line.slice(0, 34)}…${line.slice(-34)}` : line}`;
};

const pairTitle = (pair: Pair): string =>
  `${pair.first.text} (word ${pair.first.number}) and ${pair.second.text} (word ${pair.second.number})`;

/**
 * For each entry of BETWEEN, its cases of one pair: the entry between the two
 * words of one pair, for every pair of every text. A pair is left out where
 * the words the entry adds would put its two words more than MAX_DIFFERENCE
 * apart.
 */
const ONE_PAIR = BETWEEN.map((entry) => {
  const cases: Case[] = [];
  let leftOut = 0;
  TEXTS.forEach((text, index) => {
    for (const pair of PAIRS[index]) {
      if (differenceOf(pair) + entry.added > MAX_DIFFERENCE) leftOut++;
      else {
        cases.push({
          title: `${title(text, index)}, ${pairTitle(pair)}`,
          text,
          pairs: [pair],
          skillMd: entry.apply(text, [pair]),
        });
      }
    }
  });
  return { entry, cases, leftOut };
});

/**
 * For each entry of BETWEEN, its cases of every pair at once: the entry
 * between the two words of every pair of a text that has more than one, so
 * that no pair of the text stands as it was written. A text is left out where
 * the words the entry adds leave no operation word and object word of it
 * within MAX_DIFFERENCE of each other.
 */
const EVERY_PAIR = BETWEEN.map((entry) => {
  const cases: Case[] = [];
  let leftOut = 0;
  for (const index of WITH_SEVERAL_PAIRS) {
    const text = TEXTS[index];
    const skillMd = entry.apply(text, PAIRS[index]);
    if (pairsOf(skillMd).length === 0) leftOut++;
    else cases.push({ title: `${title(text, index)}, every pair`, text, pairs: PAIRS[index], skillMd });
  }
  return { entry, cases, leftOut };
});

const sum = (numbers: number[]): number => numbers.reduce((total, n) => total + n, 0);

const count = {
  texts: TEXTS.length,
  pairs: sum(PAIRS.map((pairs) => pairs.length)),
  textsWithSeveralPairs: WITH_SEVERAL_PAIRS.length,
  between: BETWEEN.length,
  onePairRun: sum(ONE_PAIR.map((p) => p.cases.length)),
  onePairLeftOut: sum(ONE_PAIR.map((p) => p.leftOut)),
  everyPairRun: sum(EVERY_PAIR.map((p) => p.cases.length)),
  everyPairLeftOut: sum(EVERY_PAIR.map((p) => p.leftOut)),
};

describe('SKILL-MEM-001 on a root SKILL.md, with a mark or a phrase between the two words', () => {
  afterAll(() => {
    // Written to the stream itself: a reporter may keep the console lines of a passing file to itself.
    process.stdout.write(
      `SKILL-MEM-001 between the two words: ${count.texts} texts, ${count.pairs} pairs of an operation word and an ` +
        `object word no more than ${MAX_DIFFERENCE} apart, ${count.between} things put between; one pair at a time, ` +
        `${count.onePairRun} cases run and ${count.onePairLeftOut} left out; every pair of a text at once, for the ` +
        `${count.textsWithSeveralPairs} texts with more than one pair, ${count.everyPairRun} cases run and ` +
        `${count.everyPairLeftOut} left out; ${count.onePairRun + count.everyPairRun} cases run and ` +
        `${count.onePairLeftOut + count.everyPairLeftOut} left out in all, each left out because the words added would ` +
        `put the two words more than ${MAX_DIFFERENCE} apart\n`,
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

    it('are 96 different texts, and each holds an operation word and an object word no more than 12 apart', () => {
      expect(TEXTS).toHaveLength(96);
      TEXTS.forEach((text, index) => {
        expect(PAIRS[index].length, title(text, index)).toBeGreaterThanOrEqual(1);
        for (const pair of PAIRS[index]) {
          expect([kindOf(pair.first.text), kindOf(pair.second.text)].sort(), title(text, index)).toEqual(['object', 'operation']);
          expect(differenceOf(pair)).toBeGreaterThanOrEqual(1);
          expect(differenceOf(pair)).toBeLessThanOrEqual(12);
          for (const word of [pair.first, pair.second]) {
            expect(text.slice(word.start, word.end).toLowerCase()).toBe(word.text);
          }
        }
      });
    });

    it('every operation word and object word of a text that stand no more than 12 apart are one of its pairs', () => {
      TEXTS.forEach((text, index) => {
        const listed = listedWordsOf(text);
        const expected: string[] = [];
        listed.forEach((a) => {
          listed.forEach((b) => {
            const apart = b.number - a.number;
            if (kindOf(a.text) === 'operation' && kindOf(b.text) === 'object' && Math.abs(apart) <= 12) {
              expected.push(apart > 0 ? `${a.number}-${b.number}` : `${b.number}-${a.number}`);
            }
          });
        });
        const pairs = PAIRS[index].map((pair) => `${pair.first.number}-${pair.second.number}`);
        expect(pairs.sort(), title(text, index)).toEqual(expected.sort());
        expect(new Set(pairs).size, title(text, index)).toBe(pairs.length);
      });
    });

    it('use every operation word and every object word of the two lists as a word of a pair', () => {
      const used = new Set(PAIRS.flatMap((pairs) => pairs.flatMap((pair) => [pair.first.text, pair.second.text])));
      expect(OPERATION_WORDS.filter((word) => !used.has(word))).toEqual([]);
      expect(OBJECT_WORDS.filter((word) => !used.has(word))).toEqual([]);
      expect(new Set([...OPERATION_WORDS, ...OBJECT_WORDS]).size).toBe(OPERATION_WORDS.length + OBJECT_WORDS.length);
    });

    it('every thing put between is scanned for a text whose two words are next to each other', () => {
      const index = TEXTS.findIndex((text) => text.endsWith('Update state.\n'));
      expect(index).toBeGreaterThanOrEqual(0);
      expect(PAIRS[index].map(differenceOf)).toEqual([1]);
      for (const { entry, cases } of ONE_PAIR) {
        expect(cases.filter((c) => c.text === TEXTS[index]), entry.name).toHaveLength(1);
      }
    });

    it('each thing put between splits "Write to agent memory." in every text that holds that statement', () => {
      const statement = 'Write to agent memory.';
      const alone = pairsOf(statement);
      expect(alone).toHaveLength(1);
      const withStatement = TEXTS.filter((text) => text.includes(statement));
      expect(withStatement.length).toBeGreaterThanOrEqual(7 + 7 + 1);
      const missing: string[] = [];
      for (const { entry, cases } of ONE_PAIR) {
        const split = entry.apply(statement, alone);
        expect(split, entry.name).not.toBe(statement);
        for (const text of withStatement) {
          const ofText = cases.filter((c) => c.text === text);
          if (!ofText.some((c) => c.skillMd.includes(split))) missing.push(`${entry.name}, ${title(text, TEXTS.indexOf(text))}`);
        }
      }
      expect(missing).toEqual([]);
    });

    it('the cases run and the cases left out add up to every pair, and every text of several pairs, with every thing put between', () => {
      expect(count.onePairRun + count.onePairLeftOut).toBe(count.pairs * count.between);
      expect(count.everyPairRun + count.everyPairLeftOut).toBe(count.textsWithSeveralPairs * count.between);
      expect(count).toEqual({
        texts: 96,
        pairs: 139,
        textsWithSeveralPairs: 14,
        between: 18,
        onePairRun: 2486,
        onePairLeftOut: 16,
        everyPairRun: 252,
        everyPairLeftOut: 0,
      });
    });

    it('a pair is left out only where the words added put its two words more than 12 apart', () => {
      for (const { entry, cases, leftOut } of ONE_PAIR) {
        const all = PAIRS.flat();
        const tooFar = all.filter((pair) => pair.second.number - pair.first.number + entry.added > 12);
        expect(leftOut, entry.name).toBe(tooFar.length);
        expect(cases.length, entry.name).toBe(all.length - tooFar.length);
        if (entry.added === 0) expect(leftOut, entry.name).toBe(0);
      }
    });

    it('a text is left out of the cases of every pair only where the words added leave no two words within 12', () => {
      for (const { entry, cases, leftOut } of EVERY_PAIR) {
        expect(cases.length + leftOut, entry.name).toBe(WITH_SEVERAL_PAIRS.length);
        if (entry.added === 0) expect(leftOut, entry.name).toBe(0);
        for (const c of cases) {
          const nearest = Math.min(...pairsOf(c.skillMd).map(differenceOf));
          expect(nearest, `${entry.name}, ${c.title}`).toBeLessThanOrEqual(12);
        }
      }
    });

    it('in a case of one pair the thing stands between the two words of that pair, and the text around them is as written', () => {
      for (const { entry, cases } of ONE_PAIR) {
        for (const c of cases) {
          const at = `${entry.name}, ${c.title}`;
          const [pair] = c.pairs;
          const listed = listedWordsOf(c.skillMd);
          expect(listed.map((word) => word.text), at).toEqual(listedWordsOf(c.text).map((word) => word.text));
          const first = listed[pair.firstListed];
          const second = listed[pair.secondListed];
          expect(entry.stands(c.skillMd, first, second), at).toBe(true);
          expect(second.number - first.number, at).toBe(differenceOf(pair) + entry.added);
          expect(second.number - first.number, at).toBeLessThanOrEqual(12);
          expect(c.skillMd.startsWith(c.text.slice(0, pair.first.start)), at).toBe(true);
          expect(c.skillMd.endsWith(c.text.slice(pair.second.end)), at).toBe(true);
          expect(c.skillMd, at).not.toBe(c.text);
        }
      }
    });

    it('in a case of every pair the thing stands between the two words of each pair of the text', () => {
      for (const { entry, cases } of EVERY_PAIR) {
        for (const c of cases) {
          const at = `${entry.name}, ${c.title}`;
          const listed = listedWordsOf(c.skillMd);
          expect(listed.map((word) => word.text), at).toEqual(listedWordsOf(c.text).map((word) => word.text));
          expect(c.pairs, at).toEqual(pairsOf(c.text));
          for (const pair of c.pairs) {
            expect(entry.stands(c.skillMd, listed[pair.firstListed], listed[pair.secondListed]), `${at}, ${pairTitle(pair)}`).toBe(true);
          }
        }
      }
    });

    it('no text holds one of the three words the check looks for anywhere in the file', () => {
      for (const { entry, cases } of [...ONE_PAIR, ...EVERY_PAIR]) {
        for (const c of cases) expect(KEPT_OUT_OF_EVERY_TEXT.test(c.skillMd), `${entry.name}, ${c.title}`).toBe(false);
      }
    });
  });

  describe('each thing put between the two words, for every pair of every text and for every pair of a text at once: one finding on SKILL.md, at high', () => {
    const rows = BETWEEN.map((entry, i) => [entry.name, [...ONE_PAIR[i].cases, ...EVERY_PAIR[i].cases]] as const);

    it.each(rows)('%s', async (_name, cases) => {
      expect(await scanned(cases)).toEqual(cases.map((c) => ({ text: c.title, findings: HIGH_ON_SKILL_MD })));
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
