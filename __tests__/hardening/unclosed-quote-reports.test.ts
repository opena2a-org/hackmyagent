/**
 * A single or double quote that does not close on its own line marks nothing
 * after it as inside a string: the rest of the line is read as code. A string
 * that opens and closes on one line is still a string.
 *
 * The scan cells write a source file whose string continues over a line break
 * with a trailing backslash, so the second line begins with the closing quote,
 * and read the finding of a real scan on that second line.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { HardeningScanner, isMatchInsideStringLiteral } from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';

type Finding = {
  checkId: string;
  passed: boolean;
  name?: string;
  severity?: string;
  file?: string;
  line?: number;
};

async function failed(checkId: string, lines: string[], fileName = 'sample.ts'): Promise<Finding[]> {
  const targetDir = tempDir('unclosed-quote-');
  await fs.writeFile(path.join(targetDir, fileName), lines.join('\n') + '\n');
  const result = await new HardeningScanner().scan({ targetDir, autoFix: false });
  return (result.findings as Finding[]).filter(
    (f) => f.checkId === checkId && !f.passed && f.file === fileName,
  );
}

/** Line one of the two-line file: a string continued past the end of the line. */
const continued = (quote: string) => `const s = ${quote}abc\\`;

/** Reads code points in the variation-selector range, the shape UNICODE-STEGO-002 matches. */
const DECODER = [
  'function read(input) {',
  '  const out = [];',
  '  for (let i = 0; i < input.length; i++) {',
  '    const cp = input.codePointAt(i);',
  '    if (cp >= 0xFE00 && cp <= 0xFE0F) out.push(cp - 0xFE00);',
  '  }',
  '  return out;',
  '}',
];

describe('a quote left open on its line', () => {
  it('a statement after the closing quote of a continued string is reported', async () => {
    const hits = await failed('NEMO-009', [continued("'"), "'; eval(input);"]);
    expect(hits).toHaveLength(1);
    expect(hits[0].name).toBe('Unsafe deserialization: eval()');
    expect(hits[0].severity).toBe('critical');
    expect(hits[0].line).toBe(2);
  });

  const sinks: Array<[string, string, string]> = [
    ['eval(input);', 'Unsafe deserialization: eval()', 'critical'],
    ['(0, eval)(input);', 'Unsafe deserialization: indirect eval()', 'critical'],
    ['new Function(input)();', 'Unsafe deserialization: new Function()', 'critical'],
    ['JSON5.parse(input);', 'Unsafe deserialization: JSON5.parse', 'high'],
  ];
  for (const quote of ["'", '"']) {
    for (const [statement, name, severity] of sinks) {
      it(`NEMO-009 reports ${statement} after a closing ${quote} on line 2`, async () => {
        const hits = await failed('NEMO-009', [continued(quote), `${quote}; ${statement}`]);
        expect(hits.map((f) => [f.name, f.severity, f.line])).toEqual([[name, severity, 2]]);
      });
    }
  }

  it('LOG-002 reports a log call after the closing quote', async () => {
    const hits = await failed('LOG-002', [continued("'"), "'; console.log(password);"]);
    expect(hits).toHaveLength(1);
    expect(hits[0].line).toBe(2);
  });

  it('UNICODE-STEGO-002 is critical with an execution sink after the closing quote', async () => {
    const hits = await failed('UNICODE-STEGO-002', [...DECODER, continued("'"), "'; eval(input);"]);
    expect(hits).toHaveLength(1);
    expect(hits[0].severity).toBe('critical');
  });

  it('UNICODE-STEGO-002 is critical with a sink token split from its paren after the closing quote', async () => {
    const hits = await failed('UNICODE-STEGO-002', [...DECODER, continued("'"), "'; eval", '(input);']);
    expect(hits).toHaveLength(1);
    expect(hits[0].severity).toBe('critical');
  });

  it('UNICODE-STEGO-005 reports a lone confusable letter after the closing quote', async () => {
    const letter = String.fromCodePoint(0x0430);
    const hits = await failed('UNICODE-STEGO-005', [continued("'"), `'; const ${letter} = 1;`]);
    expect(hits).toHaveLength(1);
    expect(hits[0].line).toBe(2);
  });
});

describe('a string that opens and closes on one line', () => {
  it("const s = 'eval(x)'; is not reported", async () => {
    expect(await failed('NEMO-009', ["const s = 'eval(x)';"])).toHaveLength(0);
  });

  it('is inside from after its opening quote through its closing quote', () => {
    const line = "const s = 'eval(x)'; run(s);";
    const open = line.indexOf("'");
    const close = line.lastIndexOf("'");
    const inside = [...line].map((_, i) => isMatchInsideStringLiteral(line, i));
    expect(inside).toEqual([...line].map((_, i) => i > open && i <= close));
  });
});

describe('isMatchInsideStringLiteral on a quote that does not close', () => {
  it("answers false for \"'; eval(x);\" at 3", () => {
    expect(isMatchInsideStringLiteral("'; eval(x);", 3)).toBe(false);
  });

  const lines: Array<[string, string]> = [
    ['a double quote', '"; eval(x);'],
    ['a quote after code', "foo('abc eval(x)"],
    ['an apostrophe in a word', "noClose = isn't; eval(x);"],
    ['an escaped quote after the open one', "'; \\' eval(x);"],
    ['the other kind of quote pair after the open one', `'; "eval(x)"`],
    ['a quote after a closed string', "f('a'); '; eval(x);"],
    ['a quote after a slash that reads two ways', "} / '; eval(x);"],
    ['a line of more than 100000 characters', `'; ${'x'.repeat(100_100)}; eval(x);`],
  ];
  for (const [what, line] of lines) {
    it(`answers false after ${what}`, () => {
      const idx = line.indexOf('eval(');
      expect(idx).toBeGreaterThan(0);
      expect(isMatchInsideStringLiteral(line, idx)).toBe(false);
    });
  }
});
