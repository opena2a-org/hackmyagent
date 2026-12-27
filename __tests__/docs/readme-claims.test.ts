/**
 * docs/claims.json is the index of what README.md claims with a number, and
 * this file is its check.
 *
 * The repository holds many tests of single README statements (the static
 * count, the chooser, the Tests badge), and nothing said which statement each
 * one proves or which statements have no test at all. The index ties each
 * numbered statement to its proof:
 *
 *   {
 *     "no_proof_yet": 12,          first key: the unproven count is one read
 *     "total": 30,
 *     "claims": [
 *       { "id": "HMA-C-001", "text": "<quoted from README.md, exactly>",
 *         "kind": "count" | "capability" | "limit" | "compatibility",
 *         "proof": [ { "file": "__tests__/...test.ts", "test": "<it title>" } ] },
 *       { "id": "HMA-C-002", "text": "...", "kind": "count",
 *         "proof": "no proof yet", "missing": "<one line: the test to write>" }
 *     ]
 *   }
 *
 * What fails here:
 *
 *   - a number in README.md that no entry's quoted text covers, by line;
 *   - an entry whose quoted text is not in README.md, or is there more than
 *     once (a quote short enough to repeat names no one statement), by id;
 *   - an entry whose test file does not exist, is not a file the suite runs,
 *     or holds no test of that name that always runs, by id;
 *   - a "no_proof_yet" or "total" at the top that is not the count below it.
 *
 * What passes and is printed: entries marked "no proof yet", with their count.
 *
 * One entry may quote inside another. A sample of the tool's output is one
 * entry, held by the test that would compare it with a run; a count inside it
 * that has a proof of its own (`255 static declared`) is a second entry.
 *
 * A number is read the way a person reads one: a word that starts with a
 * digit (`255`, `9-domain`, `0-6`, `2/2`, `'20'`), or a cardinal spelled out
 * from two up. A word that starts with a letter and holds digits is a name
 * (`v1.0.0`, `SHA-256`, `TEXT-001`, `oasb-1`, `.mcp.json:5`), as are a link
 * target, a URL, an issue reference (`#532`) and the marker of a numbered
 * list. Code blocks are read like prose: a sample of the tool's output states
 * numbers about the tool too. There is no list of exceptions: a number either
 * sits inside an entry's quoted text or fails.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import ts from 'typescript';
import { configDefaults } from 'vitest/config';
import vitestConfig from '../../vitest.config';
import { tempDir } from '../helpers/temp-dir';

const ROOT = path.resolve(__dirname, '../..');
const README = path.join(ROOT, 'README.md');
const INDEX = path.join(ROOT, 'docs', 'claims.json');

const KINDS = ['count', 'capability', 'limit', 'compatibility'];
const NO_PROOF = 'no proof yet';
const ID = /^HMA-C-\d{3}$/;

// ---------------------------------------------------------------------------
// Numbers in the README
// ---------------------------------------------------------------------------

interface ReadmeNumber {
  /** 1-based line. */
  line: number;
  /** Offsets of the number in the whole text. */
  start: number;
  end: number;
  /** The number as written. */
  text: string;
}

const SPELLED = new Set([
  'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten', 'eleven', 'twelve',
  'dozen', 'dozens', 'hundred', 'hundreds', 'thousand', 'thousands',
]);

/** `text` with every link target and bare URL overwritten by letters, offsets kept. */
function maskLinks(text: string): string {
  const fill = (s: string): string => s.replace(/[^\n]/g, 'a');
  return text
    .replace(/\]\([^)\n]*\)/g, (m) => `](${fill(m.slice(2, -1))})`)
    .replace(/https?:\/\/[^\s)>\]]+/g, fill);
}

/** Every number `text` states, in reading order. */
function readmeNumbers(text: string): ReadmeNumber[] {
  const out: ReadmeNumber[] = [];
  const masked = maskLinks(text);
  let offset = 0;
  masked.split('\n').forEach((line, i) => {
    // A word ends at white space or at the punctuation that fences a cell, a
    // bracket or a quotation. `-`, `/`, `.`, `:` and `'` stay inside the word:
    // they are what joins `SHA-256`, `2/2`, `v1.0.0` and `.mcp.json:5`.
    const words = [...line.matchAll(/[^\s|│·()[\]{};"`*<>]+/g)];
    // `1.` or `2)` opening a line is the marker of a numbered list.
    const marker = /^\s*\d+[.)](?=\s|$)/.exec(line)?.[0].length ?? 0;
    words.forEach((w) => {
      if (w.index < marker) return;
      const lead = /^[^A-Za-z0-9#@]*/.exec(w[0])![0].length;
      const core = w[0].slice(lead);
      const at = offset + w.index + lead;
      const digits = /^\d+(?:[.,]\d+)*/.exec(core);
      if (digits) {
        out.push({ line: i + 1, start: at, end: at + digits[0].length, text: digits[0] });
        return;
      }
      // `seven`, `seven.` and `seven-family`, never the `ten` inside `often`.
      const word = /^([A-Za-z]+)(?:-[A-Za-z-]+)?[^A-Za-z0-9]*$/.exec(core);
      if (word && SPELLED.has(word[1].toLowerCase())) {
        out.push({ line: i + 1, start: at, end: at + word[1].length, text: word[1] });
      }
    });
    offset += line.length + 1;
  });
  return out;
}

// ---------------------------------------------------------------------------
// Tests a file holds
// ---------------------------------------------------------------------------

interface DeclaredTest {
  /** The title as the file writes it. */
  title: string;
  /** For a title written as a template: what a name it produces looks like. */
  pattern?: RegExp;
  /** Empty when the test always runs; otherwise what keeps it from running. */
  heldBy: string;
}

const NOT_ALWAYS_RUN = new Set(['skip', 'todo', 'skipIf', 'runIf', 'fails']);

/**
 * The root name and the modifiers of a call's callee: `it.skipIf(c)('t', f)`
 * is `it` with `skipIf`, `describe.each(rows)('t', f)` is `describe` with `each`.
 */
function calleeChain(node: ts.Expression): { root: string; modifiers: string[] } | undefined {
  const modifiers: string[] = [];
  let cur: ts.Expression = node;
  for (;;) {
    if (ts.isCallExpression(cur)) cur = cur.expression;
    else if (ts.isPropertyAccessExpression(cur)) {
      modifiers.unshift(cur.name.text);
      cur = cur.expression;
    } else break;
  }
  return ts.isIdentifier(cur) ? { root: cur.text, modifiers } : undefined;
}

const literal = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * Every `it` and `test` in `source`. A title written as a literal is matched
 * as written, `%s` and all; one written as a template (`${format}: exits 1`)
 * is matched by the name of any one test it produces (`json: exits 1`).
 */
function declaredTests(source: string): DeclaredTest[] {
  const file = ts.createSourceFile('suite.ts', source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const out: DeclaredTest[] = [];
  const visit = (node: ts.Node, heldBy: string): void => {
    let inner = heldBy;
    if (ts.isCallExpression(node)) {
      const chain = calleeChain(node.expression);
      if (chain && (chain.root === 'it' || chain.root === 'test' || chain.root === 'describe')) {
        const held = chain.modifiers.find((m) => NOT_ALWAYS_RUN.has(m));
        const here = held ? `${chain.root}.${held}` : '';
        if (chain.root === 'describe') inner = heldBy || here;
        else {
          const title = node.arguments[0];
          if (title && (ts.isStringLiteral(title) || ts.isNoSubstitutionTemplateLiteral(title))) {
            out.push({ title: title.text, heldBy: heldBy || here });
          } else if (title && ts.isTemplateExpression(title)) {
            const parts = [title.head.text, ...title.templateSpans.map((span) => span.literal.text)];
            // A template that is all substitution names nothing of its own.
            if (parts.join('').trim() !== '') {
              out.push({
                title: title.getText(file).slice(1, -1),
                pattern: new RegExp(`^${parts.map(literal).join('.+')}$`, 's'),
                heldBy: heldBy || here,
              });
            }
          }
        }
      }
    }
    ts.forEachChild(node, (child) => visit(child, inner));
  };
  visit(file, '');
  return out;
}

/**
 * True when `rel` is a file `npm test` collects. vitest.config.ts includes
 * `src/**` and `__tests__/**` test files and takes out `__tests__/helpers/**`;
 * 'the reading of vitest.config.ts' below fails when that stops being so.
 */
function runBySuite(rel: string): boolean {
  if (!/^(?:__tests__|src)\/.+\.test\.ts$/.test(rel)) return false;
  return !rel.startsWith('__tests__/helpers/') && !rel.split('/').includes('node_modules');
}

// ---------------------------------------------------------------------------
// The check
// ---------------------------------------------------------------------------

interface CheckResult {
  problems: string[];
  total: number;
  noProofYet: number;
  /** One line per unproven entry: its id and the test that is missing. */
  unproven: string[];
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const short = (s: string): string => JSON.stringify(s.length > 70 ? `${s.slice(0, 67)}...` : s);

/**
 * Holds `index` (the parsed docs/claims.json) to `readme` (the text of
 * README.md) and to the test files under `root`.
 */
function checkClaims(readme: string, index: unknown, root: string = ROOT): CheckResult {
  const problems: string[] = [];
  const unproven: string[] = [];
  const spans: Array<[number, number]> = [];
  const claims = isRecord(index) && Array.isArray(index.claims) ? index.claims : undefined;
  if (!isRecord(index) || !claims) {
    return { problems: ['docs/claims.json: no "claims" list'], total: 0, noProofYet: 0, unproven };
  }

  const seen = new Set<string>();
  const sources = new Map<string, DeclaredTest[] | undefined>();
  const testsOf = (rel: string): DeclaredTest[] | undefined => {
    if (!sources.has(rel)) {
      const abs = path.resolve(root, rel);
      const inside = abs.startsWith(root + path.sep) && !path.isAbsolute(rel);
      const present = inside && fs.existsSync(abs) && fs.statSync(abs).isFile();
      sources.set(rel, present ? declaredTests(fs.readFileSync(abs, 'utf8')) : undefined);
    }
    return sources.get(rel);
  };

  claims.forEach((claim: unknown, n: number) => {
    if (!isRecord(claim) || typeof claim.id !== 'string' || !ID.test(claim.id)) {
      problems.push(`entry ${n + 1}: no id of the form HMA-C-001`);
      return;
    }
    const id = claim.id;
    const say = (what: string): void => { problems.push(`${id}: ${what}`); };
    if (seen.has(id)) say('the id is used by more than one entry');
    seen.add(id);

    if (typeof claim.text !== 'string' || claim.text.trim() === '') say('no quoted text');
    else {
      const first = readme.indexOf(claim.text);
      if (first === -1) say(`quoted text is not in README.md: ${short(claim.text)}`);
      else if (readme.indexOf(claim.text, first + 1) !== -1) {
        say(`quoted text is in README.md more than once, so it names no one statement: ${short(claim.text)}`);
      } else spans.push([first, first + claim.text.length]);
    }

    if (typeof claim.kind !== 'string' || !KINDS.includes(claim.kind)) {
      say(`kind is not one of ${KINDS.join(', ')}`);
    }

    if (claim.proof === NO_PROOF) {
      if (typeof claim.missing !== 'string' || claim.missing.trim() === '' || /[\r\n]/.test(claim.missing)) {
        say(`marked "${NO_PROOF}" without one line in "missing" saying what test is missing`);
      }
      unproven.push(`${id}: ${typeof claim.missing === 'string' ? claim.missing : ''}`);
      return;
    }
    if ('missing' in claim) say('"missing" is for an entry marked "no proof yet"; this one names a proof');
    if (!Array.isArray(claim.proof) || claim.proof.length === 0) {
      say(`names no test, and is not marked "${NO_PROOF}"`);
      return;
    }
    for (const proof of claim.proof as unknown[]) {
      if (!isRecord(proof) || typeof proof.file !== 'string' || typeof proof.test !== 'string') {
        say('a proof is not { "file": ..., "test": ... }');
        continue;
      }
      const tests = testsOf(proof.file);
      if (!tests) {
        say(`test file does not exist: ${proof.file}`);
        continue;
      }
      if (!runBySuite(proof.file)) {
        say(`${proof.file} is not a file the suite runs`);
        continue;
      }
      const name = proof.test;
      const named = tests.filter((t) => (t.pattern ? t.pattern.test(name) : t.title === name));
      if (named.length === 0) say(`no test named ${short(proof.test)} in ${proof.file}`);
      else if (named.every((t) => t.heldBy !== '')) {
        say(`the test ${short(proof.test)} in ${proof.file} does not always run (${named[0].heldBy})`);
      }
    }
  });

  for (const number of readmeNumbers(readme)) {
    if (!spans.some(([from, to]) => from <= number.start && number.end <= to)) {
      const line = readme.split('\n')[number.line - 1].trim();
      problems.push(`README.md:${number.line}: "${number.text}" is in no entry of docs/claims.json: ${short(line)}`);
    }
  }

  const noProofYet = unproven.length;
  if (Object.keys(index)[0] !== 'no_proof_yet') problems.push('docs/claims.json: "no_proof_yet" is not the first key');
  if (index.no_proof_yet !== noProofYet) {
    problems.push(`docs/claims.json: "no_proof_yet" says ${JSON.stringify(index.no_proof_yet)}, and ${noProofYet} entries are marked "${NO_PROOF}"`);
  }
  if (index.total !== claims.length) {
    problems.push(`docs/claims.json: "total" says ${JSON.stringify(index.total)}, and there are ${claims.length} entries`);
  }
  return { problems, total: claims.length, noProofYet, unproven };
}

// ---------------------------------------------------------------------------

// A checkout that rewrites line ends still holds the quotes that span lines.
const readme = fs.readFileSync(README, 'utf8').replace(/\r\n/g, '\n');
const index = JSON.parse(fs.readFileSync(INDEX, 'utf8')) as { no_proof_yet: number; total: number; claims: Array<Record<string, unknown>> };

/** A deep copy of the index, for a case that edits one entry. */
const copyOfIndex = (): typeof index => JSON.parse(JSON.stringify(index));
const proven = (): Record<string, unknown> => {
  const entry = copyOfIndex().claims.find((c) => Array.isArray(c.proof));
  expect(entry, 'the index holds no proven entry to build a case from').toBeDefined();
  return entry!;
};

describe('docs/claims.json ties each numbered README statement to its proof', () => {
  it('holds: every README number has an entry, every quote is in the README, every named test exists and runs', () => {
    const result = checkClaims(readme, index);
    // The one line a maintainer reads for how much of the front page is
    // unproven. Written to the stream directly, as the run seed is
    // (__tests__/helpers/run-seed.ts): some reporters hold back what a
    // passing test logs.
    process.stderr.write(
      `docs/claims.json: ${result.noProofYet} of ${result.total} README claims are marked "${NO_PROOF}"`
      + `${result.unproven.length ? `: ${result.unproven.map((u) => u.split(':')[0]).join(', ')}` : ''}\n`,
    );
    expect(result.problems).toEqual([]);
    expect(index.no_proof_yet).toBe(result.noProofYet);
  });

  it('reads real numbers and real entries (non-vacuity)', () => {
    const numbers = readmeNumbers(readme);
    expect(numbers.length).toBeGreaterThan(20);
    expect(numbers.map((n) => n.text)).toEqual(expect.arrayContaining(['255', '29', '164', '9']));
    expect(index.claims.length).toBeGreaterThan(10);
    expect(index.claims.some((c) => Array.isArray(c.proof))).toBe(true);
    // Each entry covers at least one number: the index lists numbered statements, not prose.
    for (const claim of index.claims) {
      expect(readmeNumbers(String(claim.text)).length, `${String(claim.id)} quotes no number`).toBeGreaterThan(0);
    }
  });

  it('the count of unproven entries is the first key of the file', () => {
    const raw = fs.readFileSync(INDEX, 'utf8');
    expect(raw).toMatch(/^\{\s*"no_proof_yet": \d+,\s*"total": \d+,/);
    expect(index.no_proof_yet).toBe(index.claims.filter((c) => c.proof === NO_PROOF).length);
    expect(index.total).toBe(index.claims.length);
  });

  it('ids are in order with no gap, so a new entry takes the next number', () => {
    expect(index.claims.map((c) => c.id)).toEqual(
      index.claims.map((_, i) => `HMA-C-${String(i + 1).padStart(3, '0')}`),
    );
  });
});

describe('what the check refuses', () => {
  it('a numbered statement planted in a copy of the README, by line', () => {
    const dir = tempDir('hma-readme-claims-');
    const copy = path.join(dir, 'README.md');
    const lines = readme.split('\n');
    const at = lines.indexOf('## Usage');
    expect(at).toBeGreaterThan(-1);
    lines.splice(at, 0, '- **Compliance**: findings map to 12 frameworks and export in four formats.', '');
    fs.writeFileSync(copy, lines.join('\n'));

    const result = checkClaims(fs.readFileSync(copy, 'utf8').replace(/\r\n/g, '\n'), index);
    expect(result.problems).toEqual([
      expect.stringMatching(new RegExp(`^README\\.md:${at + 1}: "12" is in no entry of docs/claims\\.json: `)),
      expect.stringMatching(new RegExp(`^README\\.md:${at + 1}: "four" is in no entry of docs/claims\\.json: `)),
    ]);
  });

  it('a second number planted inside a line that already has an entry', () => {
    const line = '- **Weak governance**: SOUL.md graded against a 9-domain model';
    expect(readme).toContain(line);
    const edited = readme.replace(line, `${line} of 54 controls`);
    const at = readme.split('\n').findIndex((l) => l.startsWith(line)) + 1;
    expect(checkClaims(edited, index).problems).toEqual([
      expect.stringContaining(`README.md:${at}: "54" is in no entry`),
    ]);
  });

  it('an entry that quotes text the README does not hold, by id', () => {
    const edited = copyOfIndex();
    const entry = edited.claims[0];
    const number = readmeNumbers(String(entry.text))[0].text;
    entry.text = String(entry.text).replace(number, `${number}0`);
    const result = checkClaims(readme, edited);
    expect(result.problems).toContainEqual(expect.stringMatching(new RegExp(`^${String(entry.id)}: quoted text is not in README\\.md: `)));
    // And the number that entry covered is now in no entry.
    expect(result.problems).toContainEqual(expect.stringMatching(/^README\.md:\d+: "\d+" is in no entry/));
  });

  it('an entry whose quote is short enough to be in the README twice, by id', () => {
    const edited = copyOfIndex();
    edited.claims[0].text = 'hackmyagent secure';
    expect(checkClaims(readme, edited).problems).toContainEqual(
      expect.stringContaining(`${String(edited.claims[0].id)}: quoted text is in README.md more than once`),
    );
  });

  it('an entry that names a test file that does not exist, by id', () => {
    const edited = copyOfIndex();
    const entry = edited.claims.find((c) => Array.isArray(c.proof))!;
    (entry.proof as Array<{ file: string }>)[0].file = '__tests__/docs/no-such-proof.test.ts';
    expect(checkClaims(readme, edited).problems).toEqual([
      `${String(entry.id)}: test file does not exist: __tests__/docs/no-such-proof.test.ts`,
    ]);
  });

  it('an entry that names a file outside the repository or one the suite does not run, by id', () => {
    const outside = copyOfIndex();
    const a = outside.claims.find((c) => Array.isArray(c.proof))!;
    (a.proof as Array<{ file: string }>)[0].file = '../README.md';
    expect(checkClaims(readme, outside).problems).toEqual([`${String(a.id)}: test file does not exist: ../README.md`]);

    const helper = copyOfIndex();
    const b = helper.claims.find((c) => Array.isArray(c.proof))!;
    (b.proof as Array<{ file: string }>)[0].file = '__tests__/helpers/temp-dir.ts';
    expect(checkClaims(readme, helper).problems).toEqual([
      `${String(b.id)}: __tests__/helpers/temp-dir.ts is not a file the suite runs`,
    ]);
  });

  it('an entry that names a test its file does not hold, by id', () => {
    const edited = copyOfIndex();
    const entry = edited.claims.find((c) => Array.isArray(c.proof))!;
    const proof = (entry.proof as Array<{ file: string; test: string }>)[0];
    proof.test = `${proof.test} (renamed)`;
    expect(checkClaims(readme, edited).problems).toEqual([
      expect.stringMatching(new RegExp(`^${String(entry.id)}: no test named .* in ${proof.file.replace(/[.]/g, '\\.')}$`)),
    ]);
  });

  it('an entry whose test is skipped, conditional or expected to fail, by id', () => {
    const root = tempDir('hma-readme-claims-root-');
    fs.mkdirSync(path.join(root, '__tests__'), { recursive: true });
    const rel = '__tests__/sample.test.ts';
    fs.writeFileSync(path.join(root, rel), [
      "import { describe, it, test } from 'vitest';",
      "describe('group', () => {",
      "  it('always runs', () => {});",
      "  it.skip('is skipped', () => {});",
      "  it.skipIf(process.platform === 'win32')('runs on some machines', () => {});",
      "  test.todo('is not written');",
      "  it.fails('is expected to fail', () => {});",
      "  it.each([1, 2])('runs for each row', () => {});",
      "  for (const format of ['text', 'json']) it(`${format}: runs for each format`, () => {});",
      "  it(`${'a'}${'b'}`, () => {});",
      '});',
      "describe.skip('skipped group', () => {",
      "  it('sits in a skipped group', () => {});",
      '});',
      "// it('is only a comment', () => {});",
      '',
    ].join('\n'));
    const entry = proven();
    const problemsFor = (test: string): string[] => {
      const one = { no_proof_yet: 0, total: 1, claims: [{ ...entry, id: 'HMA-C-001', proof: [{ file: rel, test }] }] };
      return checkClaims(readme, one, root).problems.filter((p) => p.startsWith('HMA-C-001: '));
    };
    expect(problemsFor('always runs')).toEqual([]);
    expect(problemsFor('runs for each row')).toEqual([]);
    expect(problemsFor('json: runs for each format')).toEqual([]);
    expect(problemsFor(': runs for each format')).toEqual([expect.stringContaining('no test named ": runs for each format"')]);
    expect(problemsFor('json: runs for each format, and more')).toEqual([expect.stringContaining('no test named')]);
    expect(problemsFor('ab')).toEqual([expect.stringContaining('no test named "ab"')]);
    expect(problemsFor('is skipped')).toEqual([expect.stringContaining('does not always run (it.skip)')]);
    expect(problemsFor('runs on some machines')).toEqual([expect.stringContaining('does not always run (it.skipIf)')]);
    expect(problemsFor('is not written')).toEqual([expect.stringContaining('does not always run (test.todo)')]);
    expect(problemsFor('is expected to fail')).toEqual([expect.stringContaining('does not always run (it.fails)')]);
    expect(problemsFor('sits in a skipped group')).toEqual([expect.stringContaining('does not always run (describe.skip)')]);
    expect(problemsFor('is only a comment')).toEqual([expect.stringContaining('no test named "is only a comment"')]);
  });

  it('an entry with neither a proof nor the mark, a mark without its line, and a kind outside the four, by id', () => {
    const bare = copyOfIndex();
    const a = bare.claims.find((c) => Array.isArray(c.proof))!;
    a.proof = [];
    expect(checkClaims(readme, bare).problems).toEqual([`${String(a.id)}: names no test, and is not marked "no proof yet"`]);

    const unexplained = copyOfIndex();
    const b = unexplained.claims.find((c) => Array.isArray(c.proof))!;
    b.proof = NO_PROOF;
    unexplained.no_proof_yet += 1;
    expect(checkClaims(readme, unexplained).problems).toEqual([
      `${String(b.id)}: marked "no proof yet" without one line in "missing" saying what test is missing`,
    ]);

    const kind = copyOfIndex();
    kind.claims[0].kind = 'promise';
    expect(checkClaims(readme, kind).problems).toEqual([
      `${String(kind.claims[0].id)}: kind is not one of count, capability, limit, compatibility`,
    ]);

    const twice = copyOfIndex();
    twice.claims[1].id = twice.claims[0].id;
    expect(checkClaims(readme, twice).problems).toContainEqual(
      `${String(twice.claims[0].id)}: the id is used by more than one entry`,
    );
  });

  it('a count at the top that is not the count of marked entries', () => {
    const edited = copyOfIndex();
    const entry = edited.claims.find((c) => Array.isArray(c.proof))!;
    entry.proof = NO_PROOF;
    entry.missing = 'A test that holds this sentence to the source it names.';
    const result = checkClaims(readme, edited);
    // The entry itself passes: "no proof yet" with its one line is allowed.
    expect(result.problems).toEqual([
      `docs/claims.json: "no_proof_yet" says ${index.no_proof_yet}, and ${index.no_proof_yet + 1} entries are marked "no proof yet"`,
    ]);
    expect(result.noProofYet).toBe(index.no_proof_yet + 1);

    const reordered = { total: index.total, no_proof_yet: index.no_proof_yet, claims: index.claims };
    expect(checkClaims(readme, reordered).problems).toEqual(['docs/claims.json: "no_proof_yet" is not the first key']);

    const dropped = copyOfIndex();
    dropped.total += 1;
    expect(checkClaims(readme, dropped).problems).toEqual([
      `docs/claims.json: "total" says ${index.total + 1}, and there are ${index.total} entries`,
    ]);
  });
});

describe('how a number is read', () => {
  const read = (text: string): string[] => readmeNumbers(text).map((n) => n.text);

  it('a word that starts with a digit is a number, wherever it stands', () => {
    expect(read('255 static checks across 63 categories')).toEqual(['255', '63']);
    expect(read('graded against a 9-domain model')).toEqual(['9']);
    expect(read('all 5 artifacts reached 0-6 of 7 analyzer families')).toEqual(['5', '0', '7']);
    expect(read('`Prompt Injection: 2/2 successful`')).toEqual(['2']);
    expect(read('── Shadow AI agents (3) ──')).toEqual(['3']);
    expect(read('Path forward: 53 -> 92 by fixing 1 critical + 3 high')).toEqual(['53', '92', '1', '3']);
    expect(read("with: { node-version: '20' }")).toEqual(['20']);
    expect(read('| Formats | 4 |')).toEqual(['4']);
    expect(read('|Formats|4|')).toEqual(['4']);
    expect(read('**1,200** tests, 99.5% of them fast')).toEqual(['1,200', '99.5']);
    expect(read('[all 12 frameworks](docs/frameworks.md)')).toEqual(['12']);
  });

  it('a cardinal spelled out from two up is a number; one, a and no are not read', () => {
    expect(read('the seven analyzers and Two formats')).toEqual(['seven', 'Two']);
    expect(read('a three-layer scan')).toEqual(['three']);
    expect(read('dozens of rules, hundreds of tests.')).toEqual(['dozens', 'hundreds']);
    expect(read('one event per command, and no MCP tool writes')).toEqual([]);
    expect(read('often, tension, eighth-note, network')).toEqual([]);
  });

  it('a name that holds digits, a link target, a URL, an issue reference and a list marker are not numbers', () => {
    expect(read('support-agent  v1.0.0 · library')).toEqual([]);
    expect(read('SHA-256, TEXT-001, SOUL-IH-003, oasb-1, Apache-2.0, x64, HMA-C-001')).toEqual([]);
    expect(read('│ .mcp.json:5')).toEqual([]);
    expect(read('- uses: actions/checkout@v4')).toEqual([]);
    expect(read('[notes](docs/2026-notes.md) and [badge](https://img.shields.io/badge/License-Apache%202.0-blue.svg)')).toEqual([]);
    expect(read('see https://example.com/2024/10 for more')).toEqual([]);
    expect(read('fixed in #532')).toEqual([]);
    expect(read('1. Install it\n2) Run it')).toEqual([]);
    // The same digits after the marker are read.
    expect(read('1. Install 3 packages')).toEqual(['3']);
  });

  it('gives the line and the place of each number', () => {
    const text = 'no number here\n- **Checks**: 255 static checks\n';
    const [n] = readmeNumbers(text);
    expect(n.line).toBe(2);
    expect(text.slice(n.start, n.end)).toBe('255');
  });
});

describe('the reading of vitest.config.ts', () => {
  // runBySuite() states in code what the config states in globs. If the suite
  // comes to collect other files, or to leave some out, this fails and that
  // function is brought in line.
  it('the suite collects the test files under src/ and __tests__/, less __tests__/helpers/', () => {
    const test = vitestConfig.test!;
    expect(test.include).toEqual(['src/**/*.test.ts', '__tests__/**/*.test.ts', '__tests__/**/*.ts']);
    expect(test.exclude).toEqual([...configDefaults.exclude, '__tests__/helpers/**']);
    expect(configDefaults.exclude.every((glob) => /node_modules|\.git/.test(glob))).toBe(true);
  });

  it('every file the index names as a proof is collected, and is not a helper', () => {
    const files = new Set(index.claims.flatMap((c) => (Array.isArray(c.proof) ? (c.proof as Array<{ file: string }>).map((p) => p.file) : [])));
    expect(files.size).toBeGreaterThan(0);
    for (const file of files) expect(runBySuite(file), file).toBe(true);
  });
});
