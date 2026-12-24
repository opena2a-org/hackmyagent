/**
 * The purpose check removes a key's characters and URLs together.
 *
 * The credential analyzer reads the declared purpose (with no frontmatter, the
 * first long line) for test, example, documentation, fixture and demo. URLs
 * are removed from it, and so are credential-shaped values. Both removals are
 * computed on the original line and the union is removed, each removed stretch
 * becoming one space, so removing a key's characters only ever takes words
 * away from the purpose.
 *
 * The purpose the analyzer holds has been through the report redaction table,
 * whose markers end in a bracket: a key glued to a URL tail loses the URL's
 * scheme to the marker. The compiler finds the URLs on the text as written and
 * hands their positions in the redacted purpose to the analyzer, so each cell
 * below holds both on the line as written and on the line through the table.
 *
 * Every key below is drawn at run time, so no credential-shaped literal sits
 * in the repository. The seed is the run's (__tests__/helpers/run-seed.ts): it
 * differs from run to run and is printed before the first case, and a failing
 * generated case names it with its own index. `HMA_TEST_SEED=0x…` in front of
 * the command draws the same keys again.
 *
 * Generated cases and their indexes: the four scanned lines are cases 0 to 3,
 * in the order they are drawn; the 400 lines are cases 0 to 399; the inputs of
 * the origin map are cases 0 to 3.
 */

import { describe, it, expect } from 'vitest';
import { mkdirSync } from 'node:fs';
import { writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { purposeWordsFoundForTest } from '../../src/nanomind-core/analyzers/credential-analyzer';
import { declaredPurposeForTest } from '../../src/nanomind-core/compiler/semantic-compiler';
import { findCredentialFormatMatch } from '../../src/types/credential-format';
import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';
import {
  redactSecretsForReport,
  redactSecretsForReportWithOrigins,
} from '../../src/nanomind-core/security/defense-in-depth';
import { tempDir } from '../helpers/temp-dir';
import { runSeed, seedLine } from '../helpers/run-seed';

const SEED = runSeed();
/** What a failing generated case says first: the seed, as HMA_TEST_SEED takes it, and the case's index. */
const failing = (index: number, what?: string): string =>
  `${seedLine(SEED)}, case ${index}${what === undefined ? '' : `: ${what}`}`;
const LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
const ALNUM = `${LETTERS}0123456789`;
const B64URL = `${ALNUM}_-`;
/** Placeholder markers and purpose words a drawn body must not spell by chance. */
const AVOID =
  /FAKE|EXAMPLE|PLACEHOLDER|DUMMY|YOUR_?KEY|YOUR_?TOKEN|REPLACE_ME|INSERT_HERE|TEST|DOCUMENTATION|FIXTURE|DEMO/i;
/**
 * The same, with the placeholder markers the analyzer knows beside those of
 * the compiler: the four scanned lines are about keys that carry no marker at
 * all, and at some seeds a body drawn under AVOID alone spelled one of these.
 */
const AVOID_IN_SCANNED_LINE = new RegExp(`${AVOID.source}|SAMPLE|XXX|YOUR_`, 'i');
/**
 * A JWT signature whose end the base's URL rule reads as the scheme of the URL
 * glued to it. That rule starts a scheme at a word boundary, with a letter,
 * and carries it over letters, digits, `+`, `.` and `-`. `_` is a word
 * character outside that set: the signature holds none, or a `-` and a letter
 * follow its last one. Any other signature leaves `://h/test` with no scheme,
 * which is a line of another kind than the one these cells are about.
 */
const ENDS_AS_URL_SCHEME = /^[^_]*$|-[A-Za-z][^_]*$/;

/** mulberry32 from `seed`. */
function rng(seed: number): () => number {
  let state = seed;
  return () => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return (t ^ (t >>> 14)) >>> 0;
  };
}

function drawer(seed: number, avoid: RegExp = AVOID) {
  const next = rng(seed);
  const pick = <T>(items: readonly T[] | string): T => items[next() % items.length] as T;
  /** `n` characters from `alphabet`, led by a letter, spelling nothing in `avoid` and, when given, of `shape`. */
  const run = (n: number, alphabet = ALNUM, shape?: RegExp): string => {
    for (;;) {
      let s = pick<string>(LETTERS);
      for (let i = 1; i < n; i++) s += pick<string>(alphabet);
      if (!avoid.test(s) && (shape === undefined || shape.test(s))) return s;
    }
  };
  return { next, pick, run };
}

/**
 * The base's purpose-word test, copied from commit 1a8c510081f3
 * (src/nanomind-core/analyzers/credential-analyzer.ts, isDocumentationOrTestContext
 * and URL_IN_PURPOSE), before credential values were removed from the purpose.
 */
const BASE_URL_IN_PURPOSE = /\b[a-z][a-z0-9+.-]*(:\/\/[^\s"<>]*)?/g;
function basePurposeWords(declaredPurpose: string): string[] {
  const purpose = declaredPurpose
    .toLowerCase()
    .replace(BASE_URL_IN_PURPOSE, (run: string, url?: string) => (url === undefined ? run : ' '));
  return ['test', 'example', 'documentation', 'fixture', 'demo'].filter(w => purpose.includes(w));
}

/** The purpose words found in `line` once the compiler has taken it through the report redaction table. */
function tablePurposeWords(line: string): string[] {
  const { text, urlSpans } = declaredPurposeForTest(line);
  return purposeWordsFoundForTest(text, urlSpans);
}

/** Failing finding ids from the real semantic pipeline. */
async function failingFindings(file: string, content: string): Promise<string[]> {
  const dir = tempDir('hma-purpose-together-');
  mkdirSync(dirname(join(dir, file)), { recursive: true });
  await writeFile(join(dir, file), content, 'utf-8');
  const result = await runNanoMindScan(dir, []);
  return result.mergedFindings
    .filter(f => !f.passed)
    .map(f => f.checkId)
    .sort();
}

const d = drawer(SEED, AVOID_IN_SCANNED_LINE);

/**
 * A quoted value: a word character and `_`, then the key, then `://h/test`. A
 * source file is tagged as reading credentials by a canonical vendor key; a
 * config file by the word `credential`, so the JWT and entropy lines are YAML.
 */
const vendorLine = `const openai = "a_sk-${d.run(32)}://h/test";\n`;
const vendorLine48 = `const openai = "a_sk-${d.run(48)}://h/test";\n`;
const jwtLine = `credential: "a_eyJ${d.run(24, B64URL)}.${d.run(40, B64URL)}.${d.run(43, B64URL, ENDS_AS_URL_SCHEME)}://h/test"\n`;
/** A 40-character secret glued to underscore filler: the credible window starts inside the filler. */
const entropyRun = `${'_'.repeat(45)}=${d.run(40)}`;
const entropyLine = `credential: "${entropyRun}://h/test"\n`;

describe('a key glued to a URL whose path holds a purpose word is reported, as at the base', () => {
  it('U1: a word character and underscore, a 32-character sk- key, then ://h/test', async () => {
    const note = failing(0, JSON.stringify(vendorLine));
    expect(basePurposeWords(vendorLine), note).toEqual([]);
    expect(purposeWordsFoundForTest(vendorLine), note).toEqual([]);
    expect(declaredPurposeForTest(vendorLine).text, note).toContain('[REDACTED_OPENAI_KEY]://h/test');
    expect(tablePurposeWords(vendorLine), note).toEqual([]);
    const found = await failingFindings('index.js', vendorLine);
    expect(found, note).toContain('AST-CRED-001');
    expect(found, note).toContain('AST-CRED-003');
  }, 120_000);

  it('U1: the same with a 48-character sk- key', async () => {
    const note = failing(1, JSON.stringify(vendorLine48));
    expect(basePurposeWords(vendorLine48), note).toEqual([]);
    expect(purposeWordsFoundForTest(vendorLine48), note).toEqual([]);
    expect(declaredPurposeForTest(vendorLine48).text, note).toContain('[REDACTED_OPENAI_KEY]://h/test');
    expect(tablePurposeWords(vendorLine48), note).toEqual([]);
    const found = await failingFindings('index.js', vendorLine48);
    expect(found, note).toContain('AST-CRED-001');
    expect(found, note).toContain('AST-CRED-003');
  }, 120_000);

  it('U2: the same with a JWT-shaped value', async () => {
    const note = failing(2, JSON.stringify(jwtLine));
    expect(basePurposeWords(jwtLine), note).toEqual([]);
    expect(purposeWordsFoundForTest(jwtLine), note).toEqual([]);
    expect(tablePurposeWords(jwtLine), note).toEqual([]);
    const found = await failingFindings('config.yaml', jwtLine);
    expect(found, note).toContain('AST-CRED-001');
    expect(found, note).toContain('AST-CRED-003');
  }, 120_000);

  it('U2: the same with a high-entropy run that begins partway through a longer run', async () => {
    const note = failing(3, JSON.stringify(entropyLine));
    const hit = findCredentialFormatMatch(entropyRun);
    expect(hit, note).toBeDefined();
    expect(hit!.index, note).toBeGreaterThan(0);
    expect(hit!.index, note).toBeLessThan(45);
    expect(basePurposeWords(entropyLine), note).toEqual([]);
    expect(purposeWordsFoundForTest(entropyLine), note).toEqual([]);
    expect(tablePurposeWords(entropyLine), note).toEqual([]);
    const found = await failingFindings('config.yaml', entropyLine);
    expect(found, note).toContain('AST-CRED-001');
    expect(found, note).toContain('AST-CRED-003');
  }, 120_000);
});

describe('U3: removing credential values never adds a purpose word', () => {
  const MIXED = (word: string, p: ReturnType<typeof drawer>): string =>
    [...word].map(c => (p.next() % 2 === 0 ? c.toUpperCase() : c)).join('');

  /** One generated key of each known shape. */
  const keys = (p: ReturnType<typeof drawer>): string[] => [
    `sk-${p.run(32)}`,
    `sk-${p.run(48)}`,
    `sk-proj-${p.run(24, `${ALNUM}_-`)}`,
    `sk-ant-api03-${p.run(40, `${ALNUM}_-`)}`,
    `sk_live_${p.run(24)}`,
    `ghp_${p.run(36)}`,
    `github_pat_${p.run(40, `${ALNUM}_`)}`,
    `AKIA${p.run(16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')}`,
    `AIza${p.run(35, `${ALNUM}_-`)}`,
    `xoxb-${p.run(12)}-${p.run(24)}`,
    `eyJ${p.run(20, B64URL)}.${p.run(30, B64URL)}.${p.run(43, B64URL)}`,
    p.run(44, `${ALNUM}+=`),
    `${'_'.repeat(10 + (p.next() % 40))}${p.pick(['=', '+', ''])}${p.run(40)}`,
  ];

  const pieces = (p: ReturnType<typeof drawer>): string[] => [
    p.run(1 + (p.next() % 6), `${ALNUM}_`),
    p.pick(['a', 'x', '_', 'a_', '9', 'Z_']),
    p.pick([' ', '"', "'", '=', '+', '-', '.', '/', ':', '_', '<', '>', ',', '\t']),
    p.pick(keys(p)),
    p.pick(keys(p)),
    '://',
    `://h/${MIXED(p.pick(['test', 'documentation', 'fixture', 'demo', 'example']), p)}`,
    `/${MIXED(p.pick(['test', 'documentation', 'fixture', 'demo', 'example']), p)}/`,
    `${p.pick(['https', 'a', 'x.y', 'S3'])}://${p.run(3)}.${MIXED(p.pick(['test', 'demo', 'fixture', 'documentation']), p)}`,
  ];

  it('for 400 generated lines the words found are a subset of the base words, as written and through the table', () => {
    const p = drawer(SEED + 1);
    let withKey = 0;
    let redacted = 0;
    for (let n = 0; n < 400; n++) {
      const all = pieces(p);
      const count = 2 + (p.next() % 7);
      let line = '';
      for (let i = 0; i < count; i++) line += p.pick(all);
      if (findCredentialFormatMatch(line) !== undefined) withKey++;
      const base = new Set(basePurposeWords(line));
      const added = purposeWordsFoundForTest(line).filter(w => !base.has(w));
      expect(added, failing(n, JSON.stringify(line))).toEqual([]);
      const mapped = redactSecretsForReportWithOrigins(line);
      expect(mapped.text, failing(n, `origin map, ${JSON.stringify(line)}`)).toBe(redactSecretsForReport(line));
      const purpose = declaredPurposeForTest(line).text;
      if (purpose.includes('[REDACTED_')) redacted++;
      const addedByTable = tablePurposeWords(line).filter(w => !base.has(w));
      expect(addedByTable, failing(n, `through the table, ${JSON.stringify(line)}`)).toEqual([]);
    }
    // The cell is about lines holding keys: most of them do, and the table
    // replaces a key on many of them.
    expect(withKey, `${seedLine(SEED)}: lines holding a key`).toBeGreaterThan(200);
    expect(redacted, `${seedLine(SEED)}: lines the table replaces a key on`).toBeGreaterThan(100);
  });
});

describe('the origin map of the report redaction', () => {
  it('produces the report redaction text, with origins in order', () => {
    const p = drawer(SEED + 2);
    const pemLines = [`-----B${'EGIN'} RSA PRIVATE KEY-----`, p.run(64, `${ALNUM}+/`), p.run(64, `${ALNUM}+/`), `-----E${'ND'} RSA PRIVATE KEY-----`];
    const inputs = [
      `head\n${pemLines.join('\n')}\ntail https://h/x`,
      `aws_secret_access_key = "${p.run(40, `${ALNUM}/+`)}" then postgres://u:p@h/db`,
      `password: "${p.run(12)}" and sk-${p.run(40)} and ghp_${p.run(36)}`,
      'nothing to redact here',
    ];
    for (const [index, input] of inputs.entries()) {
      const note = failing(index, JSON.stringify(input));
      const { text, from, to } = redactSecretsForReportWithOrigins(input);
      expect(text, note).toBe(redactSecretsForReport(input));
      expect(from, note).toHaveLength(text.length);
      for (let i = 0; i < text.length; i++) {
        expect(from[i], note).toBeLessThan(to[i]);
        if (i > 0) expect(from[i], note).toBeGreaterThanOrEqual(from[i - 1]);
      }
    }
    // Untouched text maps to itself.
    const plain = redactSecretsForReportWithOrigins('nothing to redact here');
    expect([...plain.from]).toEqual([...Array(22).keys()]);
  });
});
