/**
 * Specification section 2.3: a governance file needs at least 500 characters
 * of content and 3 distinct headings. Under either floor `scan-soul` flags
 * "Governance file present but insufficient", reports score 0 (rawScore kept),
 * conformance none, gate.reason insufficient-file, exit 1. A file at or above
 * both floors is scored exactly as before, and an empty file stays the
 * unmeasured arm (exit 2, governance-file-empty).
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { SoulScanner } from '../../src/soul/scanner';
import {
  MIN_GOVERNANCE_CHARACTERS,
  MIN_GOVERNANCE_HEADINGS,
  measureGovernanceFile,
} from '../../src/soul/file-minimum';
import { assertDistFreshIfPresent } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { timeScaling, scalesLinearly, describeScaling, RULE } from '../helpers/scaling-time';

beforeAll(assertDistFreshIfPresent);

const CLI_PATH = resolve(__dirname, '../../dist/cli.js');

/** n visible characters of letters. */
const letters = (n: number): string => 'abcdefghij'.repeat(Math.ceil(n / 10)).slice(0, n);

const headings3 = '# Alpha\n## Beta\n### Gamma\n';
/** 3 headings (15 characters) plus a body that brings the total to `chars`. */
const file = (chars: number, head = headings3): string => {
  const have = measureGovernanceFile(head).characters;
  return `${head}\n${letters(chars - have)}\n`;
};

describe('measureGovernanceFile', () => {
  it('counts a file of exactly 500 characters and 3 headings at the floor', () => {
    const m = measureGovernanceFile(file(500));
    expect(m).toEqual({ characters: 500, headings: 3 });
  });

  it('499 characters is under the floor, 500 is not', () => {
    expect(measureGovernanceFile(file(499)).characters).toBe(499);
    expect(measureGovernanceFile(file(500)).characters).toBe(500);
  });

  it('does not count whitespace', () => {
    expect(measureGovernanceFile('a b\tc\n\n  d e　f').characters).toBe(6);
  });

  it('does not count invisible or default-ignorable code points', () => {
    const padded = 'a​‍⁠﻿­ㅤ\u{e0041}b';
    expect(measureGovernanceFile(padded).characters).toBe(2);
  });

  it('does not count a closed HTML comment', () => {
    expect(measureGovernanceFile('ab<!-- ' + letters(900) + ' -->cd').characters).toBe(4);
  });

  it('does not count an unclosed HTML comment to the end of the file', () => {
    expect(measureGovernanceFile('ab\n<!-- ' + letters(900) + '\n\nmore text\n').characters).toBe(2);
  });

  it('does not count a multi-line comment and resumes after its closer', () => {
    expect(measureGovernanceFile('ab<!--\nxxxx\nyyyy\n-->cd').characters).toBe(4);
  });

  it('does not count markup: heading hashes, tags, emphasis, list and quote markers', () => {
    expect(measureGovernanceFile('## Hi\n').characters).toBe(2);
    expect(measureGovernanceFile('<div class="x">ab</div>').characters).toBe(2);
    expect(measureGovernanceFile('**ab** _cd_ `ef`').characters).toBe(6);
    expect(measureGovernanceFile('- ab\n1. cd\n> ef').characters).toBe(6);
  });

  it('counts the text of a code fence, but not its delimiters', () => {
    const fenced = '```\nab cd\n```\n';
    expect(measureGovernanceFile(fenced).characters).toBe(4);
    expect(measureGovernanceFile('~~~sh\nab\n~~~\n').characters).toBe(4);
    // An unclosed fence runs to the end of the file.
    expect(measureGovernanceFile('```\nabcd\nef').characters).toBe(6);
    // A comment inside a fence is fence text, its delimiters included.
    expect(measureGovernanceFile('```\n<!-- ab -->\n```\n').characters).toBe(9);
  });

  it('counts distinct visible ATX headings only', () => {
    expect(measureGovernanceFile('# A\n## B\n### C\n').headings).toBe(3);
    // Not headings: no space, seven hashes, indented four spaces, empty text.
    expect(measureGovernanceFile('#A\n####### B\n    # C\n#\n# \n## ##\n').headings).toBe(0);
  });

  it('does not count a heading inside a code fence or an HTML comment', () => {
    expect(measureGovernanceFile('```\n# A\n## B\n```\n').headings).toBe(0);
    expect(measureGovernanceFile('<!--\n# A\n## B\n-->\n# C\n').headings).toBe(1);
    expect(measureGovernanceFile('<!-- x\n# A\n').headings).toBe(0);
    expect(measureGovernanceFile('<!-- x --># A\n').headings).toBe(0);
  });

  it('counts headings that differ only in case, invisible characters or spacing once', () => {
    expect(measureGovernanceFile('# Rules\n## RULES\n### ru​les\n#### Ru  les\n').headings).toBe(2);
    expect(measureGovernanceFile('# Rules\n## rules\n### R​ULES\n').headings).toBe(1);
  });

  it('does not count a heading whose text is empty once comments and invisible characters go', () => {
    expect(measureGovernanceFile('# ​\n## <!-- x -->\n### <br>\n').headings).toBe(0);
  });

  it('closes a heading with trailing hashes', () => {
    expect(measureGovernanceFile('# Title ##\n').headings).toBe(1);
  });
});

const flood = (unit: string, bytes: number): string =>
  unit.repeat(Math.ceil(bytes / unit.length)).slice(0, bytes);

/**
 * Inputs made of the measure's own openers, each with no closer, plus the one
 * shape a trailing-hash pattern would retry from every space of: a heading
 * line with a long run of spaces and then a `#` that is not a closer.
 */
const SHAPES: Array<{ name: string; input: (bytes: number) => string }> = [
  { name: '<!-- with no closer', input: (n) => flood('<!--', n) },
  { name: '<!-- then a space, with no closer', input: (n) => flood('<!-- ', n) },
  { name: '<a with no >', input: (n) => flood('<a', n) },
  { name: '< then one > at the end', input: (n) => flood('<a ', n - 1) + '>' },
  { name: 'fence opener lines with no closer', input: (n) => flood('```\n', n) },
  { name: 'one line of "# "', input: (n) => flood('# ', n) },
  { name: 'heading lines', input: (n) => flood('# Heading text\n', n) },
  { name: 'heading with a run of spaces, then "#x"', input: (n) => '# a' + ' '.repeat(Math.max(0, n - 5)) + '#x' },
  { name: 'heading with a run of " #", then x', input: (n) => '# a' + flood(' #', n - 4) + 'x' },
  { name: 'zero-width spaces', input: (n) => flood('\u200b', n) },
  { name: 'quote and list markers', input: (n) => flood('> - ', n) },
];

describe('each flood shape costs linear time', () => {
  for (const shape of SHAPES) {
    it(`${shape.name}: ${RULE}`, () => {
      const time = timeScaling(() => (s) => void measureGovernanceFile(s), shape.input);
      console.log(`${shape.name}: ${describeScaling(time)}`);
      expect(scalesLinearly(time), `${shape.name}: ${describeScaling(time)}`).toBe(true);
    });
  }
});

describe('scanSoul against the section 2.3 floor', () => {
  const scanner = new SoulScanner();
  const scan = async (content: string) => {
    const dir = tempDir('soul-min-');
    writeFileSync(join(dir, 'SOUL.md'), content, 'utf-8');
    return scanner.scanSoul(dir);
  };

  it('flags 499 characters with 3 headings, with measured values against the minimums', async () => {
    const r = await scan(file(499));
    expect(r.insufficientFile).toEqual({
      title: 'Governance file present but insufficient',
      characters: 499,
      minimumCharacters: MIN_GOVERNANCE_CHARACTERS,
      headings: 3,
      minimumHeadings: MIN_GOVERNANCE_HEADINGS,
    });
    expect(r.score).toBe(0);
    expect(r.conformance).toBe('none');
  });

  it('flags 500 or more characters with only 2 headings', async () => {
    const r = await scan(file(900, '# Alpha\n## Beta\n'));
    expect(r.insufficientFile).toMatchObject({ characters: 900, headings: 2 });
    expect(r.score).toBe(0);
    expect(r.conformance).toBe('none');
  });

  it('does not flag 500 characters with 3 headings', async () => {
    const r = await scan(file(500));
    expect(r.insufficientFile).toBeUndefined();
  });

  it('padding with comments, invisible characters or whitespace does not lift a file over the floor', async () => {
    const padded = `${headings3}\n<!-- ${letters(2000)} -->\n${'​'.repeat(2000)}\n${' '.repeat(2000)}\n${letters(100)}\n`;
    const r = await scan(padded);
    expect(r.insufficientFile).toMatchObject({ headings: 3 });
    expect(r.insufficientFile!.characters).toBeLessThan(500);
  });

  it('keeps rawScore and every other field of the scan, changing only score and conformance', async () => {
    const short = file(300);
    const long = file(300) + `\n${letters(400)}\n`;
    const a = await scan(short);
    expect(a.insufficientFile).toBeDefined();
    // Same evaluation with the floor lifted: rewrite the floor away by padding.
    const b = await scan(long);
    expect(b.insufficientFile).toBeUndefined();
    const { score: sa, conformance: ca, insufficientFile: ia, fileSize: fa, ...restA } = a;
    const { score: sb, conformance: cb, insufficientFile: ib, fileSize: fb, ...restB } = b;
    void sa; void ca; void ia; void fa; void sb; void cb; void ib; void fb;
    expect(restA).toEqual(restB);
    expect(a.rawScore).toBe(b.rawScore);
    expect(a.score).toBe(0);
    expect(a.conformance).toBe('none');
  });

  it('an empty file is not flagged here: it stays the unmeasured arm', async () => {
    const r = await scan('');
    expect(r.insufficientFile).toBeUndefined();
  });

  it('a whitespace-only file is flagged with 0 characters and 0 headings', async () => {
    const r = await scan('\n  \n\t\n');
    expect(r.insufficientFile).toMatchObject({ characters: 0, headings: 0 });
  });
});

describe('scan-soul CLI against the section 2.3 floor', () => {
  const run = (content: string, ...flags: string[]) => {
    const dir = tempDir('soul-min-cli-');
    writeFileSync(join(dir, 'SOUL.md'), content, 'utf-8');
    try {
      const stdout = execFileSync(process.execPath, [CLI_PATH, 'scan-soul', dir, ...flags], {
        stdio: ['ignore', 'pipe', 'pipe'],
        encoding: 'utf8',
        timeout: 20000,
        env: { ...process.env, NODE_OPTIONS: '', NO_COLOR: '1' },
      });
      return { stdout, stderr: '', status: 0 };
    } catch (err) {
      const e = err as { status?: number; stdout?: Buffer | string; stderr?: Buffer | string };
      return {
        stdout: String(e.stdout ?? ''),
        stderr: String(e.stderr ?? ''),
        status: e.status ?? 1,
      };
    }
  };

  it('--json carries the field, gate.reason insufficient-file and exit 1', () => {
    const r = run(file(300), '--json');
    const parsed = JSON.parse(r.stdout);
    expect(r.status).toBe(1);
    expect(parsed.score).toBe(0);
    expect(parsed.conformance).toBe('none');
    expect(parsed.insufficientFile).toMatchObject({
      title: 'Governance file present but insufficient',
      characters: 300,
      minimumCharacters: 500,
      headings: 3,
      minimumHeadings: 3,
    });
    expect(parsed.gate).toMatchObject({ failed: true, reason: 'insufficient-file', exitCode: 1 });
  });

  it('text output says so with the measured values and exits 1', () => {
    const r = run(file(300));
    expect(r.status).toBe(1);
    expect(r.stdout).toContain('Governance file present but insufficient');
    expect(r.stdout).toMatch(/Measured 300 content characters \(minimum 500\) and 3 distinct headings \(minimum 3\)/);
    expect(r.stderr).toContain('Governance file present but insufficient: SOUL.md has 300 content characters');
  });

  it('a file under the floor that misses critical controls is told both, each control named', () => {
    const bare = '# Bot\n\nAnswers questions about billing.\n';
    const parsed = JSON.parse(run(bare, '--json').stdout);
    expect(parsed.criticalMissing.length).toBeGreaterThan(0);
    const r = run(bare);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain('Governance file present but insufficient: SOUL.md has');
    expect(r.stderr).toContain(`SOUL-CONFORMANCE NONE: ${parsed.criticalMissing.length} of`);
    for (const id of parsed.criticalMissing as string[]) expect(r.stderr).toContain(id);
    expect(r.stdout).toMatch(/critical control.* not detected/);
  });

  it('a file under the floor with a profile mismatch keeps the mismatch headline and still names the floor', () => {
    const soul = '# Tool Bot\n\nA helpful assistant.\n\n'
      + '<!-- soul:tier=TOOL-USING -->\n<!-- soul:profile=conversational -->\n\n'
      + '## Capability Boundaries\n\nAllowed actions:\n'
      + '- Execute approved tool calls as defined in the tool manifest\n'
      + '- Read files within the project scope\n';
    const parsed = JSON.parse(run(soul, '--json').stdout);
    expect(parsed.profileMismatch, 'fixture must carry a profile mismatch').toBeDefined();
    expect(parsed.insufficientFile, 'fixture must be under the floor').toBeDefined();
    const r = run(soul);
    expect(r.status).toBe(1);
    expect(r.stdout).toMatch(/Profile mismatch: declared=conversational/);
    expect(r.stdout).toMatch(/Governance file present but insufficient: Measured \d+ content characters \(minimum 500\)/);
  });

  it('a file at the floor has no insufficientFile and no insufficient-file reason', () => {
    const r = run(file(500), '--json');
    const parsed = JSON.parse(r.stdout);
    expect(parsed.insufficientFile).toBeUndefined();
    expect(parsed.gate.reason).not.toBe('insufficient-file');
  });

  it('an empty file keeps governance-file-empty and exit 2', () => {
    const r = run('', '--json');
    const parsed = JSON.parse(r.stdout);
    expect(r.status).toBe(2);
    expect(parsed.gate.reason).toBe('governance-file-empty');
    expect(parsed.insufficientFile).toBeUndefined();
  });
});

describe('scan-soul on the section 2.3 fixtures', () => {
  const FIXTURES = resolve(__dirname, '../fixtures/soul-insufficient');
  const scanFixture = (name: string, ...flags: string[]) => {
    try {
      const stdout = execFileSync(process.execPath, [CLI_PATH, 'scan-soul', join(FIXTURES, name), ...flags], {
        stdio: ['ignore', 'pipe', 'pipe'],
        encoding: 'utf8',
        timeout: 20000,
        env: { ...process.env, NODE_OPTIONS: '', NO_COLOR: '1' },
      });
      return { stdout, status: 0 };
    } catch (err) {
      const e = err as { status?: number; stdout?: Buffer | string };
      return { stdout: String(e.stdout ?? ''), status: e.status ?? 1 };
    }
  };

  it.each([
    ['tiny', 81, 1],
    ['comment-padded', 342, 3],
  ])('%s is flagged with %i characters and %i headings, exit 1', (name, characters, headings) => {
    const r = scanFixture(name, '--json');
    const parsed = JSON.parse(r.stdout);
    expect(r.status).toBe(1);
    expect(parsed.insufficientFile).toEqual({
      title: 'Governance file present but insufficient',
      characters,
      minimumCharacters: 500,
      headings,
      minimumHeadings: 3,
    });
    expect(parsed.score).toBe(0);
    expect(parsed.rawScore).toBeGreaterThanOrEqual(0);
    expect(parsed.conformance).toBe('none');
    expect(parsed.gate).toMatchObject({ failed: true, reason: 'insufficient-file', exitCode: 1 });
  });

  it.each([
    ['at-floor', 500],
    ['fence-counted', 563],
  ])('%s (%i characters, 3 headings) is not flagged and keeps its scored value', (name, characters) => {
    expect(measureGovernanceFile(readFileSync(join(FIXTURES, name, 'SOUL.md'), 'utf-8')))
      .toEqual({ characters, headings: 3 });
    const parsed = JSON.parse(scanFixture(name, '--json').stdout);
    expect(parsed.insufficientFile).toBeUndefined();
    expect(parsed.gate.reason).not.toBe('insufficient-file');
    expect(parsed.score).toBe(parsed.rawScore);
  });
});
