/**
 * A credential written as a keyword argument, or as an unquoted value in a
 * `.env`, shell or settings file, is reported by AST-CRED-003, and by
 * AST-CRED-001 where that rule applies.
 *
 * Each case puts one credential in one position and expects every finding of
 * the two rules on the file: check id, severity and cited line, with no flag,
 * setting or ignore file. The files are scanned the way `secure` scans them:
 * the static checks, then the semantic pass merged over them. `.env` lines are
 * reported by SEM-CRED-002 as well; that row is not read here.
 *
 * `report.py` is the file of #1239. Here it holds a credential beside the
 * arguments that pass a variable. The rows it has without one are in
 * `keyword-argument-variable-rows-pinned.test.ts`.
 *
 * The values are drawn at run time from a fixed seed, so no credential-shaped
 * literal sits in the repository and every run draws the same ones. The seed is
 * in the name of the outer block, so a failure prints it.
 */

import { describe, it, expect } from 'vitest';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { SecurityFindingDraft } from '../../src/hardening/security-check';
import type { ASTFinding } from '../../src/nanomind-core/analyzers/capability-analyzer';
import { analyzeCredentials } from '../../src/nanomind-core/analyzers/credential-analyzer';
import { SemanticCompiler } from '../../src/nanomind-core/compiler/semantic-compiler';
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

function rowsOf(findings: ReadonlyArray<SecurityFindingDraft | ASTFinding>): Row[] {
  return findings
    .filter(f => !f.passed && RULES.includes(f.checkId))
    .map((f): Row => [f.checkId, f.severity, f.line])
    .sort((a, b) => a[0].localeCompare(b[0]) || (a[2] ?? 0) - (b[2] ?? 0));
}

/** Every failing row of the two rules on a tree that holds one file. */
async function reported(file: string, lines: string[], eol = '\n'): Promise<Row[]> {
  const dir = tempDir('hma-keyword-argument-');
  mkdirSync(dirname(join(dir, file)), { recursive: true });
  writeFileSync(join(dir, file), lines.map(l => l + eol).join(''), 'utf-8');
  const statics = await new HardeningScanner().scan({ targetDir: dir });
  const { mergedFindings } = await runNanoMindScan(dir, statics.findings, statics.projectType);
  const rows = mergedFindings.filter(f => RULES.includes(f.checkId) && !f.passed);
  expect(rows.map(f => f.file), 'the file each row names').toEqual(rows.map(() => file));
  return rowsOf(rows);
}

/** What the two rules report on a text handed to them under the path `file`. */
async function reportedByTheRules(file: string, lines: string[]): Promise<Row[]> {
  const content = `${lines.join('\n')}\n`;
  const compiler = new SemanticCompiler({ useNanoMind: false });
  const { ast } = await compiler.compile(content, file);
  return rowsOf(analyzeCredentials(ast, a => compiler.verifyAST(a), undefined, content));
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
/** The rows of a recognised vendor value in source code. */
const vendor = (line: number): Row[] => [['AST-CRED-001', 'high', line], ['AST-CRED-003', 'critical', line]];
/** The rows of a value in a settings or shell file that also names a session. */
const besideSession = (line: number): Row[] => [['AST-CRED-001', 'medium', line], ['AST-CRED-003', 'high', line]];

const at = (name: string, call: string, rows = high(2)): Case => ({ name, lines: ['import http', call], rows });

const QUOTED: Case[] = [
  at('double quotes', `connect(token="${mixedCase}")`),
  at('single quotes', `connect(token='${mixedCase}')`),
  at('triple quotes', `connect(token="""${mixedCase}""")`),
  at('an f-string', `connect(token=f"${mixedCase}")`),
  at('a bytes literal', `connect(token=b"${mixedCase}")`),
  at('a raw string', `connect(token=r'${mixedCase}')`),
  at('spaces around the equals sign', `connect(token = "${mixedCase}")`),
  at('a string joined to an empty one', `connect(token="" "${mixedCase}")`),
  at('a string added to a variable', `connect(token=prefix + "${mixedCase}")`),
  at('the fallback of an or', `connect(token=token or "${mixedCase}")`),
  at('the fallback of an environment read', `connect(token=os.environ.get("APP_TOKEN", "${mixedCase}"))`),
  at('a nested call', `connect(auth=Auth(token="${mixedCase}"))`),
  at('a dict call', `connect(**dict(token="${mixedCase}"))`),
  at('a decorator', `@connect(token="${mixedCase}")`),
  at('a class statement', `class Client(Base, token="${mixedCase}"): pass`),
  {
    name: 'a call over several lines',
    lines: ['connect(', '    host=host,', `    token="${mixedCase}",`, ')'],
    rows: high(3),
  },
  {
    name: 'a value on the line after the equals sign',
    lines: ['connect(', '    token=(', `        "${mixedCase}"`, '    ),', ')'],
    rows: high(3),
  },
];

const VENDOR: Case[] = [
  at('a GitHub token under token', `connect(token="${githubToken}")`, vendor(2)),
  at('a GitHub token under a name that is no credential noun', `connect(auth="${githubToken}")`, vendor(2)),
  at('an AWS secret under aws_secret_access_key', `connect(aws_secret_access_key="${awsSecret}")`, vendor(2)),
  at('a DigitalOcean token under do_token', `connect(do_token="${digitalOceanToken}")`),
];

const SPELLED_LIKE_A_NAME: Case[] = [
  at('groups of lowercase letters and digits', `connect(token="${nameLike}")`),
  at('a password made of words', `connect(password="${longWords}")`),
  at('a value equal to the name of its argument', `connect(${longWords}="${longWords}")`),
  {
    name: 'a value equal to a variable of the file',
    lines: ['import http', `connect(token="${longWords}")`, `${longWords} = 1`],
    rows: high(2),
  },
];

const HELD_IN_TEXT: Case[] = [
  at('an unquoted value in a commented call', `# connect(token=${mixedCase})`),
  at('a NAME=value inside a quoted argument', `run(cmd="DB_PASSWORD=${words} ./migrate")`),
  at('a NAME=value inside a quoted list item', `run(env=["DB_PASSWORD=${words}"])`),
  at('a value equal to its name inside a quoted argument', `run(cmd="${words}=${words}")`),
  { name: 'a NAME=value line of a docstring', lines: ['"""', `DB_PASSWORD=${words}`, '"""'], rows: high(2) },
  { name: 'a call inside a triple-quoted value', lines: ['ENV = """', `connect(token=${mixedCase})`, '"""'], rows: high(2) },
];

const TEXT_AROUND_THE_LITERAL: Case[] = [
  { name: 'below a comment with an apostrophe', lines: ["# don't cache", `connect(token="${mixedCase}")`], rows: high(2) },
  at('before a comment with an apostrophe', `connect(token="${mixedCase}")  # don't cache`),
  at('after a string that holds a hash sign', `connect(channel="#ops", token="${mixedCase}")`),
  at('after a string that holds an escaped quote', `connect(label="a \\" b", token="${mixedCase}")`),
  { name: 'below an unclosed triple quote', lines: ['label = """', `connect(token="${mixedCase}")`], rows: high(2) },
  at('in a call that is not closed', `connect(token="${mixedCase}"`),
  { name: 'in a file Python 3 does not parse', lines: ['print "connecting"', `connect(token="${mixedCase}")`], rows: high(2) },
  { ...at('in a file with CRLF line ends', `connect(token="${mixedCase}")`), eol: '\r\n' },
  { ...at('in scripts/test_client.py', `connect(token="${mixedCase}")`), file: 'scripts/test_client.py' },
  { ...at('in examples/client.py', `connect(token="${mixedCase}")`), file: 'examples/client.py' },
];

/** A value written after the equals sign with no quotes around it, in code the file runs. */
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

/** An unquoted value on line 2 of `file`, below `first`. */
const below = (name: string, file: string, first: string, line: string, rows = high(2)): Case => ({
  name,
  file,
  lines: [first, line],
  rows,
});

const UNQUOTED_ENV: Case[] = [
  below('DB_PASSWORD in .env', '.env', 'DB_HOST=localhost', `DB_PASSWORD=${words}`),
  { name: 'DB_PASSWORD on the only line of .env', file: '.env', lines: [`DB_PASSWORD=${words}`], rows: high(1) },
  below('DB_PASSWORD in .env.production', '.env.production', 'DB_HOST=localhost', `DB_PASSWORD=${words}`),
  below('do_token in .env', '.env', 'DB_HOST=localhost', `do_token=${digitalOceanToken}`),
  below('a mixed-case APP_TOKEN in .env', '.env', 'DB_HOST=localhost', `APP_TOKEN=${mixedCase}`),
  below('a value equal to its name', '.env', 'DB_HOST=localhost', `${words}=${words}`),
  below('a value followed by a comma', '.env', 'DB_HOST=localhost', `DB_PASSWORD=${words},`),
  below('a commented line', '.env', 'DB_HOST=localhost', `# DB_PASSWORD=${words}`),
  below('a line laid out as a Python call', '.env', 'DB_HOST=localhost', `connect(DB_PASSWORD=${words})`),
  below('below a line of Python', '.env', 'import os', `DB_PASSWORD=${words}`),
];

const UNQUOTED_SHELL: Case[] = [
  below('export do_token in .envrc', '.envrc', '# deploy', `export do_token=${digitalOceanToken}`),
  below('export DB_PASSWORD in .envrc', '.envrc', '# deploy', `export DB_PASSWORD=${words}`),
  below('DB_PASSWORD in front of a command', '.envrc', '# deploy', `DB_PASSWORD=${words} ./migrate`),
  below('export do_token in .env.sh', '.env.sh', '#!/bin/sh', `export do_token=${digitalOceanToken}`),
  below('export DB_PASSWORD in .env.sh', '.env.sh', '#!/bin/sh', `export DB_PASSWORD=${words}`),
  below('below a Python shebang', '.env.sh', '#!/usr/bin/env python3', `DB_PASSWORD=${words}`),
  below('export do_token beside the word session', '.envrc', '# session store', `export do_token=${digitalOceanToken}`, besideSession(2)),
  below('export DB_PASSWORD beside the word session', '.envrc', '# session store', `export DB_PASSWORD=${words}`, besideSession(2)),
];

const UNQUOTED_ELSEWHERE: Case[] = [
  below('DB_PASSWORD in settings.conf', 'settings.conf', 'DB_HOST=localhost', `DB_PASSWORD=${words}`),
  below('a value equal to its name in settings.conf', 'settings.conf', 'DB_HOST=localhost', `${words}=${words}`),
  below('DB_PASSWORD under a session section of settings.ini', 'settings.ini', '[session]', `DB_PASSWORD=${words}`, besideSession(2)),
  below('DB_PASSWORD under a session key of compose.yaml', 'compose.yaml', 'session:', `  - DB_PASSWORD=${words}`, besideSession(2)),
  below('export do_token in a YAML run step', 'steps.yaml', 'steps:', `  - run: export do_token=${digitalOceanToken}`),
  {
    name: 'export do_token in a shell block of a Markdown file',
    file: 'notes.md',
    lines: ['# Setup', '', '```sh', `export do_token=${digitalOceanToken}`, '```'],
    rows: high(4),
  },
  {
    name: 'a call in a Python block of a Markdown file',
    file: 'notes.md',
    lines: ['# Setup', '', '```python', `connect(DB_PASSWORD=${words})`, '```'],
    rows: high(4),
  },
  below('a call in a JavaScript file', 'client.js', '// client', `connect(token=${mixedCase})`),
];

const BLOCKS: Array<[string, Case[]]> = [
  ['a quoted value of a Python keyword argument', QUOTED],
  ['a vendor value of a Python keyword argument', VENDOR],
  ['a quoted value spelled like a variable name', SPELLED_LIKE_A_NAME],
  ['a value held in a string or a comment of a Python file', HELD_IN_TEXT],
  ['a quoted value and the text or path around it', TEXT_AROUND_THE_LITERAL],
  ['an unquoted value of a Python keyword argument', UNQUOTED_ARGUMENT],
  ['an unquoted value in a .env file', UNQUOTED_ENV],
  ['an unquoted value in a shell file', UNQUOTED_SHELL],
  ['an unquoted value in another file', UNQUOTED_ELSEWHERE],
];

describe(`credentials in keyword arguments and unquoted values are reported (seed ${SEED})`, () => {
  for (const [block, cases] of BLOCKS) {
    describe(block, () => {
      for (const { name, file = PY, lines, eol, rows } of cases) {
        it(`${name}: ${rows.map(([id, severity]) => `${id} ${severity}`).join(', ')}`, async () => {
          expect(await reported(file, lines, eol)).toEqual(rows);
        }, 120_000);
      }
    });
  }

  // The two rules are handed the text of `deploy.sh` directly.
  describe('the rules on the text of a deploy.sh', () => {
    const cases: Array<[name: string, first: string, line: string, rows: Row[]]> = [
      ['export do_token', '#!/bin/sh', `export do_token=${digitalOceanToken}`, high(2)],
      ['export DB_PASSWORD', '#!/bin/sh', `export DB_PASSWORD=${words}`, high(2)],
      ['export do_token beside the word session', '# session store', `export do_token=${digitalOceanToken}`, besideSession(2)],
      ['export DB_PASSWORD beside the word session', '# session store', `export DB_PASSWORD=${words}`, besideSession(2)],
    ];
    for (const [name, first, line, rows] of cases) {
      it(`${name}: ${rows.map(([id, severity]) => `${id} ${severity}`).join(', ')}`, async () => {
        expect(await reportedByTheRules('deploy.sh', [first, line])).toEqual(rows);
      }, 120_000);
    }
  });

  // A row that names the first long run of the file cites the variable where
  // that stands first. Its line is left open in those cases.
  describe('report.py: a credential beside arguments that pass a variable', () => {
    const REPORT = 'report.py';
    const open = (rows: Row[]) => rows.map(([id, severity]) => [id, severity]);

    it('a quoted value on the line above: AST-CRED-003 high', async () => {
      const lines = ['build(', `    token="${mixedCase}",`, `    ${PASSES_A_VARIABLE},`, '    split_meta=split_meta,)'];
      expect(await reported(REPORT, lines)).toEqual(high(2));
    }, 120_000);

    it('a quoted value on the line below: AST-CRED-003 high', async () => {
      const lines = ['build(', `    ${PASSES_A_VARIABLE},`, `    token="${mixedCase}",`, '    split_meta=split_meta,)'];
      expect(open(await reported(REPORT, lines))).toEqual([['AST-CRED-003', 'high']]);
    }, 120_000);

    it('a quoted value on the same line: AST-CRED-003 high', async () => {
      const lines = ['import http', `build(${PASSES_A_VARIABLE}, split_meta=split_meta, token="${mixedCase}")`];
      expect(await reported(REPORT, lines)).toEqual(high(2));
    }, 120_000);

    it('a quoted value equal to the name of its argument: AST-CRED-003 high', async () => {
      const lines = ['build(', `    ${PASSES_A_VARIABLE},`, `    ${longWords}="${longWords}",)`];
      expect(open(await reported(REPORT, lines))).toEqual([['AST-CRED-003', 'high']]);
    }, 120_000);

    it('a GitHub token on the line above: AST-CRED-001 high, AST-CRED-003 critical', async () => {
      const lines = ['build(', `    token="${githubToken}",`, `    ${PASSES_A_VARIABLE},`, '    split_meta=split_meta,)'];
      expect(await reported(REPORT, lines)).toEqual(vendor(2));
    }, 120_000);

    it('a GitHub token on the line below: AST-CRED-001 high, AST-CRED-003 critical on its line', async () => {
      const lines = ['build(', `    ${PASSES_A_VARIABLE},`, `    token="${githubToken}",`, '    split_meta=split_meta,)'];
      const rows = await reported(REPORT, lines);
      expect(open(rows)).toEqual([['AST-CRED-001', 'high'], ['AST-CRED-003', 'critical']]);
      expect(rows[1][2]).toBe(3);
    }, 120_000);

    it('an unquoted GitHub token on the line above: AST-CRED-001 high, AST-CRED-003 critical', async () => {
      const lines = ['build(', `    token=${githubToken},`, `    ${PASSES_A_VARIABLE},`, '    split_meta=split_meta,)'];
      expect(await reported(REPORT, lines)).toEqual(vendor(2));
    }, 120_000);

    it('an unquoted GitHub token on the line below: AST-CRED-001 high, AST-CRED-003 critical on its line', async () => {
      const lines = ['build(', `    ${PASSES_A_VARIABLE},`, `    token=${githubToken},`, '    split_meta=split_meta,)'];
      const rows = await reported(REPORT, lines);
      expect(open(rows)).toEqual([['AST-CRED-001', 'high'], ['AST-CRED-003', 'critical']]);
      expect(rows[1][2]).toBe(3);
    }, 120_000);

    it('an unquoted GitHub token on the same line: AST-CRED-001 high, AST-CRED-003 critical', async () => {
      const lines = ['import http', `build(${PASSES_A_VARIABLE}, split_meta=split_meta, token=${githubToken})`];
      expect(await reported(REPORT, lines)).toEqual(vendor(2));
    }, 120_000);

    it('an unquoted GitHub token as the value of tokenizer_provenance: AST-CRED-001 high, AST-CRED-003 critical', async () => {
      const lines = ['build(', `    tokenizer_provenance=${githubToken},`, '    split_meta=split_meta,)'];
      expect(await reported(REPORT, lines)).toEqual(vendor(2));
    }, 120_000);

    it('an unquoted mixed-case value on the line above: AST-CRED-003 high', async () => {
      const lines = ['build(', `    token=${mixedCase},`, `    ${PASSES_A_VARIABLE},`, '    split_meta=split_meta,)'];
      expect(await reported(REPORT, lines)).toEqual(high(2));
    }, 120_000);

    it('an unquoted mixed-case value on the line below: AST-CRED-003 high', async () => {
      const lines = ['build(', `    ${PASSES_A_VARIABLE},`, `    token=${mixedCase},`, '    split_meta=split_meta,)'];
      expect(open(await reported(REPORT, lines))).toEqual([['AST-CRED-003', 'high']]);
    }, 120_000);

    it('an unquoted mixed-case value on the same line: AST-CRED-003 high', async () => {
      const lines = ['import http', `build(${PASSES_A_VARIABLE}, split_meta=split_meta, token=${mixedCase})`];
      expect(await reported(REPORT, lines)).toEqual(high(2));
    }, 120_000);
  });
});
