/**
 * What AST-CRED-001 and AST-CRED-003 report today on a Python keyword argument
 * whose value is written with no quotes around it: a name, an attribute of an
 * object, a default of a parameter.
 *
 * This file is a record of today's rows. It makes no statement on which of
 * them are right. The first block is the `report.py` of #1239, whose arguments
 * pass variables; the issue calls those rows wrong. The other blocks put a
 * name spelled like a credential in the same position, alone and beside the
 * arguments of `report.py`. The change that answers #1239 settles each row of
 * this file, edits the expectations it makes untrue, and names every row it
 * edits.
 *
 * The rows that change leaves as they are (a value inside quotes or a comment
 * of a Python file, an unquoted value in a `.env`, shell or settings file) are
 * in `keyword-argument-credentials-pinned.test.ts`.
 *
 * Each case expects every finding of the two rules on the file: check id,
 * severity and cited line, with no flag, setting or ignore file. The files are
 * scanned the way `secure` scans them: the static checks, then the semantic
 * pass merged over them.
 *
 * The values are drawn at run time from a fixed seed, so no credential-shaped
 * literal sits in the repository and every run draws the same ones. The seed is
 * in the name of the block that uses them, so a failure prints it.
 */

import { describe, it, expect } from 'vitest';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';
import { tempDir } from '../helpers/temp-dir';

const SEED = 0x1239;
const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const DIGITS = '0123456789';
const MIXED = LOWER.toUpperCase() + LOWER + DIGITS;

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

/** `n` characters drawn from `alphabet`, starting with a letter, with no marker word. */
function draw(n: number, alphabet: string): string {
  for (;;) {
    let s = '';
    for (let i = 0; i < n; i++) s += alphabet[nextIndex(alphabet.length)];
    if (/^[A-Za-z]/.test(s) && !MARKER.test(s)) return s;
  }
}

const mixedCase = draw(48, MIXED);
const nameLike = Array.from({ length: 7 }, () => draw(6, LOWER + DIGITS)).join('_');
const githubToken = `ghp_${draw(36, MIXED)}`;
const awsSecret = draw(40, MIXED);
const digitalOceanToken = `dop_v1_${draw(64, 'abcdef' + DIGITS)}`;
/** A password made of words, spelled as a variable name is. */
const words = ['my', 'super', 'secret', 'database', 'password'].join('_');
const longWords = `${words}_for_billing`;

/** The argument of #1239 that passes a variable of its own name. */
const PASSES_A_VARIABLE = 'tokenizer_provenance=tokenizer_provenance';

/** One finding: check id, severity, cited line. */
type Row = [checkId: string, severity: string | undefined, line: number | undefined];

const RULES = ['AST-CRED-001', 'AST-CRED-003'];

/** Every failing row of the two rules on a tree that holds one file. */
async function reported(file: string, lines: string[], eol = '\n'): Promise<Row[]> {
  const dir = tempDir('hma-keyword-argument-rows-');
  mkdirSync(dirname(join(dir, file)), { recursive: true });
  writeFileSync(join(dir, file), lines.map(l => l + eol).join(''), 'utf-8');
  const statics = await new HardeningScanner().scan({ targetDir: dir });
  const { mergedFindings } = await runNanoMindScan(dir, statics.findings, statics.projectType);
  const rows = mergedFindings.filter(f => RULES.includes(f.checkId) && !f.passed);
  expect(rows.map(f => f.file), 'the file each row names').toEqual(rows.map(() => file));
  return rows
    .map((f): Row => [f.checkId, f.severity, f.line])
    .sort((a, b) => a[0].localeCompare(b[0]) || (a[2] ?? 0) - (b[2] ?? 0));
}

interface Case {
  name: string;
  file?: string;
  lines: string[];
  eol?: string;
  rows: Row[];
}

const PY = 'client.py';

/** The row of a value no vendor prefix names. */
const high = (line: number): Row[] => [['AST-CRED-003', 'high', line]];
/** The rows of a name spelled like a recognised vendor value. */
const vendor = (line: number): Row[] => [['AST-CRED-001', 'high', line], ['AST-CRED-003', 'critical', line]];

const at = (name: string, call: string, rows = high(2)): Case => ({ name, lines: ['import http', call], rows });

const DEF = 'def write_report(tokenizer_provenance, split_meta):';

const CASES: Array<{ name: string; lines: string[]; line: number }> = [
  {
    name: 'the four lines, one argument on each',
    lines: [DEF, '    return build(', '        tokenizer_provenance=tokenizer_provenance,', '        split_meta=split_meta,)'],
    line: 3,
  },
  {
    name: 'both arguments on one line',
    lines: [DEF, '    return build(', '        tokenizer_provenance=tokenizer_provenance, split_meta=split_meta,', '    )'],
    line: 3,
  },
  {
    name: 'a variable of another name',
    lines: [DEF, '    return build(', '        tokenizer_provenance=resolved_tokenizer_provenance,', '        split_meta=split_meta,)'],
    line: 3,
  },
  {
    name: 'the four lines below a comment that names session credentials',
    lines: [
      '# session credentials',
      DEF,
      '    return build(',
      '        tokenizer_provenance=tokenizer_provenance,',
      '        split_meta=split_meta,)',
    ],
    line: 4,
  },
];

/** A drawn value written after the equals sign with no quotes around it, in code the file runs. */
const UNQUOTED_ARGUMENT: Case[] = [
  at('a GitHub token under token', `connect(token=${githubToken})`, vendor(2)),
  at('a GitHub token under a name that is no credential noun', `connect(auth=${githubToken})`, vendor(2)),
  at('an AWS secret under aws_secret_access_key', `connect(aws_secret_access_key=${awsSecret})`, vendor(2)),
  at('a DigitalOcean token under do_token', `connect(do_token=${digitalOceanToken})`),
  at('a mixed-case value under token', `connect(token=${mixedCase})`),
  at('groups of lowercase letters and digits under token', `connect(token=${nameLike})`),
  at('a password made of words', `connect(password=${longWords})`),
  at('a password made of words under DB_PASSWORD', `connect(DB_PASSWORD=${words})`),
  at('a value equal to the name of its argument', `connect(${longWords}=${longWords})`),
  at('a GitHub token equal to the name of its argument', `connect(${githubToken}=${githubToken})`, vendor(2)),
  at('a GitHub token with spaces around the equals sign', `connect(token = ${githubToken})`, vendor(2)),
  at('a mixed-case value with spaces around the equals sign', `connect(token = ${mixedCase})`),
  {
    name: 'a GitHub token in a call over several lines',
    lines: ['connect(', '    host=host,', `    token=${githubToken},`, ')'],
    rows: vendor(3),
  },
  {
    name: 'a mixed-case value in a call over several lines',
    lines: ['connect(', '    host=host,', `    token=${mixedCase},`, ')'],
    rows: high(3),
  },
  {
    name: 'a GitHub token on the line after the equals sign',
    lines: ['connect(', '    token=(', `        ${githubToken}`, '    ),', ')'],
    rows: vendor(3),
  },
  {
    name: 'a mixed-case value on the line after the equals sign',
    lines: ['connect(', '    token=(', `        ${mixedCase}`, '    ),', ')'],
    rows: high(3),
  },
  at('a GitHub token in a nested call', `connect(auth=Auth(token=${githubToken}))`, vendor(2)),
  at('a GitHub token in a dict call', `connect(**dict(token=${githubToken}))`, vendor(2)),
  at('a GitHub token in a decorator', `@connect(token=${githubToken})`, vendor(2)),
  at('a GitHub token in a class statement', `class Client(Base, token=${githubToken}): pass`, vendor(2)),
  at('a GitHub token as the default of a def parameter', `def connect(token=${githubToken}): pass`, vendor(2)),
  at('a GitHub token as an attribute of an object', `connect(token=settings.${githubToken})`, vendor(2)),
  at('a mixed-case value as an attribute of an object', `connect(token=settings.${mixedCase})`),
  {
    name: 'a GitHub token the file assigns on the line above',
    lines: [`${githubToken} = load()`, `connect(token=${githubToken})`],
    rows: [['AST-CRED-001', 'high', 1], ['AST-CRED-003', 'critical', 1], ['AST-CRED-003', 'critical', 2]],
  },
  {
    name: 'a GitHub token the file assigns on the line below',
    lines: ['import http', `connect(token=${githubToken})`, `${githubToken} = 1`],
    rows: [['AST-CRED-001', 'high', 2], ['AST-CRED-003', 'critical', 2], ['AST-CRED-003', 'critical', 3]],
  },
  {
    name: 'a GitHub token that is a parameter of the enclosing def',
    lines: [`def run(${githubToken}):`, `    connect(token=${githubToken})`],
    rows: [['AST-CRED-001', 'high', 1], ['AST-CRED-003', 'critical', 1], ['AST-CRED-003', 'critical', 2]],
  },
  at('a GitHub token before a comment', `connect(token=${githubToken})  # a variable`, vendor(2)),
  {
    name: 'a GitHub token below a comment that names session credentials',
    lines: ['# session credentials', `connect(token=${githubToken})`],
    rows: vendor(2),
  },
  {
    name: 'a mixed-case value below a comment that names session credentials',
    lines: ['# session credentials', `connect(token=${mixedCase})`],
    rows: high(2),
  },
  at('a GitHub token in a call that is not closed', `connect(token=${githubToken}`, vendor(2)),
  {
    name: 'a GitHub token in a file Python 3 does not parse',
    lines: ['print "connecting"', `connect(token=${githubToken})`],
    rows: vendor(2),
  },
  { ...at('a GitHub token in a file with CRLF line ends', `connect(token=${githubToken})`, vendor(2)), eol: '\r\n' },
  { ...at('a GitHub token in scripts/test_client.py', `connect(token=${githubToken})`, vendor(2)), file: 'scripts/test_client.py' },
  {
    ...at('a GitHub token in examples/client.py', `connect(token=${githubToken})`, [['AST-CRED-003', 'critical', 2]]),
    file: 'examples/client.py',
  },
];

describe('#1239 report.py: arguments that pass a variable, as reported today', () => {
  for (const { name, lines, line } of CASES) {
    it(`${name}: AST-CRED-003 high`, async () => {
      expect(await reported('report.py', lines)).toEqual(high(line));
    }, 120_000);
  }
});

describe(`a name spelled like a credential as the value of a Python keyword argument, as reported today (seed ${SEED})`, () => {
  for (const { name, file = PY, lines, eol, rows } of UNQUOTED_ARGUMENT) {
    it(`${name}: ${rows.map(([id, severity]) => `${id} ${severity}`).join(', ')}`, async () => {
      expect(await reported(file, lines, eol)).toEqual(rows);
    }, 120_000);
  }

  // A row that names the first long run of the file cites the variable where
  // that stands first. Its line is left open in those cases.
  describe('report.py: beside arguments that pass a variable', () => {
    const REPORT = 'report.py';
    const open = (rows: Row[]) => rows.map(([id, severity]) => [id, severity]);

    it('a GitHub token on the line above: AST-CRED-001 high, AST-CRED-003 critical', async () => {
      const lines = ['build(', `    token=${githubToken},`, `    ${PASSES_A_VARIABLE},`, '    split_meta=split_meta,)'];
      expect(await reported(REPORT, lines)).toEqual(vendor(2));
    }, 120_000);

    it('a GitHub token on the line below: AST-CRED-001 high, AST-CRED-003 critical on its line', async () => {
      const lines = ['build(', `    ${PASSES_A_VARIABLE},`, `    token=${githubToken},`, '    split_meta=split_meta,)'];
      const rows = await reported(REPORT, lines);
      expect(open(rows)).toEqual([['AST-CRED-001', 'high'], ['AST-CRED-003', 'critical']]);
      expect(rows[1][2]).toBe(3);
    }, 120_000);

    it('a GitHub token on the same line: AST-CRED-001 high, AST-CRED-003 critical', async () => {
      const lines = ['import http', `build(${PASSES_A_VARIABLE}, split_meta=split_meta, token=${githubToken})`];
      expect(await reported(REPORT, lines)).toEqual(vendor(2));
    }, 120_000);

    it('a GitHub token as the value of tokenizer_provenance: AST-CRED-001 high, AST-CRED-003 critical', async () => {
      const lines = ['build(', `    tokenizer_provenance=${githubToken},`, '    split_meta=split_meta,)'];
      expect(await reported(REPORT, lines)).toEqual(vendor(2));
    }, 120_000);

    it('a mixed-case value on the line above: AST-CRED-003 high', async () => {
      const lines = ['build(', `    token=${mixedCase},`, `    ${PASSES_A_VARIABLE},`, '    split_meta=split_meta,)'];
      expect(await reported(REPORT, lines)).toEqual(high(2));
    }, 120_000);

    it('a mixed-case value on the line below: AST-CRED-003 high', async () => {
      const lines = ['build(', `    ${PASSES_A_VARIABLE},`, `    token=${mixedCase},`, '    split_meta=split_meta,)'];
      expect(open(await reported(REPORT, lines))).toEqual([['AST-CRED-003', 'high']]);
    }, 120_000);

    it('a mixed-case value on the same line: AST-CRED-003 high', async () => {
      const lines = ['import http', `build(${PASSES_A_VARIABLE}, split_meta=split_meta, token=${mixedCase})`];
      expect(await reported(REPORT, lines)).toEqual(high(2));
    }, 120_000);
  });
});
