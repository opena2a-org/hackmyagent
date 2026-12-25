import { describe, it, expect } from 'vitest';
import * as fs from 'fs/promises';
import * as path from 'path';
import {
  HardeningScanner,
  nemo009CallsOnLine,
  newNemo009Carries,
  type Nemo009Carries,
} from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';

/**
 * NEMO-009 findings on and after a line whose template-literal walk takes
 * more than 100,000 steps. Each cell holds the finding at the severity the
 * scanner gives it, with no flag, setting or ignore file.
 *
 * After such a line the scanner reads the lines that follow twice while the
 * readings differ: once with the template still open, as the line left it,
 * and once from code. A call that either reading leaves in code is reported.
 */

const OVER = 150_000;

type Row = [checkId: string, name: string, line: number | undefined, severity: string];

async function nemo009(file: string, text: string): Promise<Row[]> {
  const root = tempDir('nemo9-long-tpl-');
  await fs.writeFile(path.join(root, file), text);
  const findings: any[] = await (new HardeningScanner() as any).checkNemoClawPatterns(root, false);
  return findings
    .filter((f) => f.checkId === 'NEMO-009' && !f.passed)
    .map((f) => [f.checkId, f.name, f.line, f.severity]);
}

const evalAt = (line: number): Row => ['NEMO-009', 'Unsafe deserialization: eval()', line, 'critical'];

describe('NEMO-009 on the line after a template-opening line of more than 100,000 characters', () => {
  it('reports eval(x) on the next line as critical', async () => {
    const text = 'const doc = `' + 'x'.repeat(OVER) + '\neval(x)\n';
    expect(await nemo009('app.ts', text)).toEqual([evalAt(2)]);
  });

  it('reports it in a .js file as well', async () => {
    const text = 'const doc = `' + 'x'.repeat(OVER) + '\neval(x)\n';
    expect(await nemo009('app.js', text)).toEqual([evalAt(2)]);
  });

  it('reports eval(x) two lines after it as critical', async () => {
    const text = 'const doc = `' + 'x'.repeat(OVER) + '\nplain text\neval(x)\n';
    expect(await nemo009('app.ts', text)).toEqual([evalAt(3)]);
  });

  it('reports new Function, an indirect eval and JSON5.parse on the next line', async () => {
    const text =
      'const doc = `' + 'x'.repeat(OVER) + '\nnew Function(body); globalThis.eval(y); JSON5.parse(t);\n';
    expect(await nemo009('app.ts', text)).toEqual([
      ['NEMO-009', 'Unsafe deserialization: indirect eval()', 2, 'critical'],
      ['NEMO-009', 'Unsafe deserialization: new Function()', 2, 'critical'],
      ['NEMO-009', 'Unsafe deserialization: JSON5.parse', 2, 'high'],
    ]);
  });

  it('reports eval(x) on the next line when the template opens after 150,000 characters of code', async () => {
    const text = 'a=b.c(d);'.repeat(Math.ceil(OVER / 9)) + 'const doc = `open\neval(x)\n';
    expect(await nemo009('app.ts', text)).toEqual([evalAt(2)]);
  });

  it('reports eval(x) on the next line when the long line is itself a continuation of a template', async () => {
    const text = 'const doc = `first\n' + 'x'.repeat(OVER) + '\neval(x)\n';
    expect(await nemo009('app.ts', text)).toEqual([evalAt(3)]);
  });
});

describe('NEMO-009 on the line after a long line that ends inside a block comment', () => {
  it('reports eval(x) after a template that opens and closes on the next line', async () => {
    const text = 'a=b.c(d);'.repeat(Math.ceil(OVER / 9)) + '/* open\n` */ `; eval(x);\n';
    expect(await nemo009('app.ts', text)).toEqual([evalAt(2)]);
  });
});

describe('NEMO-009 on a long line whose slashes spend the fork budget before a long template', () => {
  it('reports the eval( the line holds past 100,000 characters as critical', async () => {
    // Eight `}` + template + `/` groups: the string-literal walk stops
    // branching at the seventh and reads the rest of the line as code.
    const text = '}`a`/1;'.repeat(8) + 'const t = `' + 'x'.repeat(OVER) + ' eval(x) `;\n';
    expect(await nemo009('app.ts', text)).toEqual([evalAt(1)]);
  });
});

describe('NEMO-009 where a template opened on a line of more than 100,000 characters closes', () => {
  const OPEN = 'const doc = `' + 'x'.repeat(OVER);

  it('reports eval(userInput) after the closing backtick on the next line', async () => {
    const text = OPEN + '\n`; eval(userInput);\n';
    expect(await nemo009('app.ts', text)).toEqual([evalAt(2)]);
  });

  it('reports it in a .js file as well', async () => {
    const text = OPEN + '\n`; eval(userInput);\n';
    expect(await nemo009('app.js', text)).toEqual([evalAt(2)]);
  });

  it('reports new Function, both indirect evals and JSON5.parse after the closing backtick', async () => {
    const text = OPEN + '\n`; new Function(body);\nglobalThis.eval(y);\n(0, eval)(z);\nJSON5.parse(t);\n';
    expect(await nemo009('app.ts', text)).toEqual([
      ['NEMO-009', 'Unsafe deserialization: new Function()', 2, 'critical'],
      ['NEMO-009', 'Unsafe deserialization: indirect eval()', 3, 'critical'],
      ['NEMO-009', 'Unsafe deserialization: indirect eval()', 4, 'critical'],
      ['NEMO-009', 'Unsafe deserialization: JSON5.parse', 5, 'high'],
    ]);
  });

  it('reports the code after a template that closes two lines later', async () => {
    const text = OPEN + '\nplain text\n`; eval(userInput);\n';
    expect(await nemo009('app.ts', text)).toEqual([evalAt(3)]);
  });

  it('reports the code on the lines after the one that closes it', async () => {
    const text = OPEN + '\nplain text\n`;\nconst a = 1;\neval(userInput);\n';
    expect(await nemo009('app.ts', text)).toEqual([evalAt(5)]);
  });

  it('reports the code after a template that runs over a second such line', async () => {
    const text = OPEN + '\n' + 'y'.repeat(OVER) + '\n`; eval(userInput);\n';
    expect(await nemo009('app.ts', text)).toEqual([evalAt(3)]);
  });

  it('reports the code after a template that closes on a second such line', async () => {
    const text = OPEN + '\n' + 'y'.repeat(OVER) + '`; eval(userInput);\neval(again);\n';
    expect(await nemo009('app.ts', text)).toEqual([evalAt(2), evalAt(3)]);
  });

  it('reports the code on the line after a block comment opened on such a line, with a backtick in its text', async () => {
    const text = 'a=b.c(d);'.repeat(Math.ceil(OVER / 9)) + '/* open\n a ` b */\neval(userInput);\n';
    expect(await nemo009('app.ts', text)).toEqual([evalAt(3)]);
  });

  it('reports one finding, not two, where both readings leave the call in code', async () => {
    const text = OPEN + '`;\neval(userInput);\n';
    expect(await nemo009('app.ts', text)).toEqual([evalAt(2)]);
  });
});

describe('the two carries after a line of more than 100,000 characters', () => {
  const both = (carries: Nemo009Carries): boolean[][] =>
    [carries.settled, carries.dropped].map((c) => [c.inTemplateLiteral, c.inBlockComment]);

  it('differ after a line that leaves a template open, and agree again on a line that settles both', () => {
    const carries = newNemo009Carries();
    nemo009CallsOnLine('const doc = `' + 'x'.repeat(OVER), carries);
    expect(both(carries)).toEqual([[true, false], [false, false]]);
    // One backtick closes the template in one reading and opens one in the other.
    nemo009CallsOnLine('`;', carries);
    expect(both(carries)).toEqual([[false, false], [true, false]]);
    // The line comment ends the first reading's line in code; the backtick in
    // it closes the template of the second.
    nemo009CallsOnLine('// a ` b', carries);
    expect(both(carries)).toEqual([[false, false], [false, false]]);
  });

  it('stay the same after a line under that count', () => {
    const carries = newNemo009Carries();
    nemo009CallsOnLine('const doc = `' + 'x'.repeat(90_000), carries);
    expect(both(carries)).toEqual([[true, false], [true, false]]);
    expect(nemo009CallsOnLine('eval(x)', carries).bareEval).toBe(false);
  });
});
