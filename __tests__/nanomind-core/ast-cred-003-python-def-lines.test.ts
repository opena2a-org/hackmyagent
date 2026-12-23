/**
 * A credential on or beside a Python `def` line is reported by AST-CRED-003.
 *
 * The rule reads the bytes that follow a credential noun, and a `def` line is
 * read like any other line. Each test below puts one credential-shaped value
 * in one position a `def` line gives it (the name, a default, the body, a
 * comment, a string that holds a `def` line, a file that is not Python) and
 * expects the finding, its severity and its line, with no flag, setting or
 * ignore file.
 *
 * A long method name made of words is reported by the same route, for example
 * `def test_readme_names_the_tokens_the_suite_accepts(self):`. That report is a
 * false positive. It is not asserted here, so these tests hold the reports of
 * real values and stay as they are when the false positive is corrected.
 *
 * The values are drawn at run time from a fixed seed, so no credential-shaped
 * literal sits in the repository and every run draws the same ones. The seed is
 * in the name of the outer block, so a failure prints it.
 */

import { describe, it, expect } from 'vitest';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';
import { tempDir } from '../helpers/temp-dir';

const SEED = 0x3307;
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

/** Drawn groups joined by underscores: a value laid out as a Python name is. */
function drawGroups(groups: number, width: number, alphabet: string): string {
  return Array.from({ length: groups }, () => draw(width, alphabet)).join('_');
}

const mixedCase = draw(48, MIXED);
const lowerAndDigits = drawGroups(7, 6, LOWER + DIGITS);
const hexGroups = drawGroups(6, 8, 'abcdef' + DIGITS);
const lettersOnly = drawGroups(7, 6, LOWER);
const githubToken = `ghp_${draw(36, MIXED)}`;

interface Reported {
  severity: string;
  file: string | undefined;
  line: number | undefined;
}

/** The failing AST-CRED-003 findings of the real semantic pipeline over one file. */
async function reported(file: string, lines: string[]): Promise<Reported[]> {
  const dir = tempDir('hma-python-def-');
  mkdirSync(dirname(join(dir, file)), { recursive: true });
  writeFileSync(join(dir, file), `${lines.join('\n')}\n`, 'utf-8');
  const result = await runNanoMindScan(dir, []);
  return result.mergedFindings
    .filter(f => !f.passed && f.checkId === 'AST-CRED-003')
    .map(f => ({ severity: f.severity, file: f.file, line: f.line }));
}

interface Position {
  name: string;
  file?: string;
  lines: string[];
  /** 1-based line of the value. */
  line: number;
  severity?: string;
}

const PY = 'client.py';

const VALUE_IS_THE_NAME: Position[] = [
  {
    name: 'a mixed-case value',
    lines: ['class TokenStore:', `    def ${mixedCase}(self):`, '        return None'],
    line: 2,
  },
  {
    name: 'groups of lowercase letters and digits',
    lines: ['class TokenStore:', `    def ${lowerAndDigits}(self):`, '        return None'],
    line: 2,
  },
  {
    name: 'groups of hexadecimal digits',
    lines: ['class TokenStore:', `    def ${hexGroups}(self):`, '        return None'],
    line: 2,
  },
  {
    name: 'groups of drawn lowercase letters',
    lines: ['class TokenStore:', `    def ${lettersOnly}(self):`, '        return None'],
    line: 2,
  },
  {
    name: 'a value that follows the word token in the name itself',
    lines: ['class Store:', `    def token_${mixedCase}(self):`, '        return None'],
    line: 2,
  },
  {
    name: 'an async def',
    lines: ['class TokenStore:', `    async def ${mixedCase}(self):`, '        return None'],
    line: 2,
  },
  {
    name: 'a def at the start of the line',
    lines: ['# token helpers', `def ${mixedCase}():`, '    return None'],
    line: 2,
  },
  {
    name: 'a def followed by a tab',
    lines: ['class TokenStore:', `    def\t${mixedCase}(self):`, '        return None'],
    line: 2,
  },
  {
    name: 'a def with no parameter list',
    lines: ['# token', `def ${mixedCase}`],
    line: 2,
  },
  {
    name: 'a GitHub token',
    lines: ['class TokenStore:', `    def ${githubToken}(self):`, '        return None'],
    line: 2,
    severity: 'critical',
  },
];

const VALUE_IS_ON_THE_LINE: Position[] = [
  {
    name: 'the default of a parameter',
    lines: ['import http', `def connect(token="${mixedCase}"):`, '    return token'],
    line: 2,
  },
  {
    name: 'the default of an annotated parameter',
    lines: ['import http', `def connect(self, token: str = '${lowerAndDigits}') -> str:`, '    return token'],
    line: 2,
  },
  {
    name: 'a default on a continuation line',
    lines: ['def connect(', '    host,', `    token="${mixedCase}",`, '):', '    return token'],
    line: 3,
  },
  {
    name: 'a body on the def line',
    lines: ['import http', `def connect(): token = "${mixedCase}"; return token`],
    line: 2,
  },
  {
    name: 'a comment after the def',
    lines: ['import http', `def connect(self):  # token ${mixedCase}`, '    return None'],
    line: 2,
  },
  {
    name: 'a GitHub token as a default',
    lines: ['import http', `def connect(token="${githubToken}"):`, '    return token'],
    line: 2,
    severity: 'critical',
  },
];

const TEXT_READS_LIKE_A_DEF: Position[] = [
  {
    name: 'a string value that begins with def',
    lines: ['import http', `token = "def ${mixedCase}(self):"`],
    line: 2,
  },
  {
    name: 'a def line inside a triple-quoted value',
    lines: ['token = """', `def ${mixedCase}(self):`, '"""'],
    line: 2,
  },
  {
    name: 'a def line in a comment',
    lines: ['import http', '# token', `# def ${mixedCase}(self):`],
    line: 3,
  },
  {
    name: 'a value that is also the name of a function defined below it',
    lines: ['import http', `token = "${lettersOnly}"`, '', `def ${lettersOnly}():`, '    return token'],
    line: 2,
  },
  {
    name: 'a value made of words, laid out as a method name',
    lines: ['import http', 'token = "open_the_garden_gate_and_count_every_blue_lantern"'],
    line: 2,
  },
];

const OTHER_FILES: Position[] = [
  {
    name: 'a Python file under scripts/ named test_*.py',
    file: 'scripts/test_readme_tokens.py',
    lines: ['class TokenStore:', `    def ${mixedCase}(self):`, '        return None'],
    line: 2,
  },
  {
    name: 'a JavaScript file',
    file: 'client.js',
    lines: ['// token', `// def ${mixedCase}(self):`],
    line: 2,
  },
  {
    name: 'a YAML file',
    file: 'config.yaml',
    lines: ['token: |', `  def ${mixedCase}(self):`],
    line: 2,
  },
  {
    name: 'a Markdown file',
    file: 'notes.md',
    lines: ['# Token', '', `def ${mixedCase}(self):`],
    line: 3,
  },
];

const BLOCKS: Array<[string, Position[]]> = [
  ['the value is the name in the def', VALUE_IS_THE_NAME],
  ['the value is elsewhere in the def statement', VALUE_IS_ON_THE_LINE],
  ['the value sits in text that reads like a def', TEXT_READS_LIKE_A_DEF],
  ['the def line is in another file', OTHER_FILES],
];

describe(`AST-CRED-003 reports a credential on or beside a def line (seed ${SEED})`, () => {
  for (const [block, positions] of BLOCKS) {
    describe(block, () => {
      for (const { name, file = PY, lines, line, severity = 'high' } of positions) {
        it(`${name}: ${severity}`, async () => {
          expect(await reported(file, lines)).toEqual([{ severity, file, line }]);
        }, 120_000);
      }
    });
  }

  // The finding names one line of the file. The line is left open here: the
  // method name above the value is long enough to be the one it names.
  describe('a method with a long name stands above the value', () => {
    const longName = 'test_readme_names_the_tokens_the_suite_accepts';

    it('a value in the method body: high', async () => {
      const found = await reported(PY, [
        `def ${longName}(self):`,
        `    token = "${mixedCase}"`,
        '    return token',
      ]);
      expect(found.map(f => f.severity)).toEqual(['high']);
    }, 120_000);

    it('a value in a default of the same def: high', async () => {
      const found = await reported(PY, [
        `def ${longName}(self, token="${mixedCase}"):`,
        '    return token',
      ]);
      expect(found.map(f => f.severity)).toEqual(['high']);
    }, 120_000);

    it('a value as the name of the next method: high', async () => {
      const found = await reported(PY, [
        `def ${longName}(self):`,
        '    return None',
        '',
        '# token',
        `def ${mixedCase}(self):`,
        '    return None',
      ]);
      expect(found.map(f => f.severity)).toEqual(['high']);
    }, 120_000);
  });
});
