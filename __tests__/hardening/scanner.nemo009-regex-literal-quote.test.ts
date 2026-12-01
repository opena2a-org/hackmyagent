import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { HardeningScanner, isMatchInsideStringLiteral } from '../../src/hardening/scanner';
import * as fs from 'fs/promises';
import * as path from 'path';
import * as os from 'os';

/**
 * NEMO-009 TS/JS gate: a quote character inside a regex literal is regex
 * text, not a string opener.
 *
 * The gate asks `isMatchInsideStringLiteral(codeLine, idx)` about each sink
 * match, and that walk lexes regex literals, so the apostrophe in `/won't/g`
 * is part of the regex. These tests pin the scanner's answer on such lines:
 * every sink the gate checks reports at the severity it carries on the
 * default branch, and strings and comments next to a regex literal are still
 * read as strings and comments.
 */
describe('NEMO-009: a quote inside a regex literal does not hide a sink after it', () => {
  let scanner: HardeningScanner;
  let tempDir: string;

  beforeEach(async () => {
    scanner = new HardeningScanner();
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'hackmyagent-nemo009-regex-'));
  });

  afterEach(async () => {
    await fs.rm(tempDir, { recursive: true, force: true });
  });

  type Finding = {
    checkId?: string;
    passed?: boolean;
    name?: string;
    severity?: string;
    line?: number;
    file?: string;
  };

  async function nemo009For(fileName: string, lines: string[]): Promise<Finding[]> {
    await fs.writeFile(path.join(tempDir, fileName), lines.join('\n'));
    const result = await scanner.scan({ targetDir: tempDir });
    return (result.findings as Finding[]).filter(
      (f) => f.checkId === 'NEMO-009' && !f.passed && f.file === fileName,
    );
  }

  // The line from the report, word for word.
  const REPORTED_LINE = "const cleaned = raw.replace(/won't/g, ''); eval(payload);";

  it('the predicate reads eval( after /won\'t/g as code', () => {
    const idx = REPORTED_LINE.indexOf('eval(');
    expect(idx).toBeGreaterThan(0);
    expect(isMatchInsideStringLiteral(REPORTED_LINE, idx)).toBe(false);
  });

  it('the reported line yields a CRITICAL bare eval() finding at its line', async () => {
    const hits = await nemo009For('reported.ts', [
      'const raw = String(input);',
      REPORTED_LINE,
    ]);
    expect(hits).toHaveLength(1);
    expect(hits[0].name).toBe('Unsafe deserialization: eval()');
    expect(hits[0].severity).toBe('critical');
    expect(hits[0].line).toBe(2);
  });

  // One case for each quote character a regex body can hold, and for each
  // place in a regex where the quote can sit.
  const quoteShapes: Array<[string, string]> = [
    ['a regex holding an apostrophe', "const c = raw.replace(/won't/g, ''); eval(payload);"],
    ['a regex holding a double quote', 'const c = raw.replace(/say "hi/g, ""); eval(payload);'],
    ['a regex holding a backtick', 'const c = raw.replace(/a`b/g, ""); eval(payload);'],
    ['a regex holding a quote inside a character class', `const re = /['"\`]/g; eval(payload);`],
    ['a regex holding an escaped quote', String.raw`const re = /it\'s/; eval(payload);`],
    ['a regex holding a quote after an escaped slash', String.raw`const re = /a\/'b/; eval(payload);`],
    ['a regex with a quote after return', "function f() { return /won't/.test(s) || eval(payload); }"],
    ['a regex with a quote as a call argument', "check(/won't/, eval(payload));"],
  ];
  for (const [holder, line] of quoteShapes) {
    it(`bare eval() after ${holder} is CRITICAL`, async () => {
      const hits = await nemo009For('shape.js', [line]);
      expect(hits).toHaveLength(1);
      expect(hits[0].name).toBe('Unsafe deserialization: eval()');
      expect(hits[0].severity).toBe('critical');
      expect(hits[0].line).toBe(1);
    });
  }

  it('globalThis.eval() after /won\'t/g is a CRITICAL indirect eval() finding', async () => {
    const hits = await nemo009For('indirect.ts', [
      "const cleaned = raw.replace(/won't/g, ''); globalThis.eval(payload);",
    ]);
    expect(hits).toHaveLength(1);
    expect(hits[0].name).toBe('Unsafe deserialization: indirect eval()');
    expect(hits[0].severity).toBe('critical');
  });

  it('(0, eval)() after /won\'t/g is a CRITICAL indirect eval() finding', async () => {
    const hits = await nemo009For('comma-eval.ts', [
      "const cleaned = raw.replace(/won't/g, ''); (0, eval)(payload);",
    ]);
    expect(hits.map((h) => h.name)).toContain('Unsafe deserialization: indirect eval()');
    const indirect = hits.find((h) => h.name === 'Unsafe deserialization: indirect eval()')!;
    expect(indirect.severity).toBe('critical');
  });

  it('new Function() after /won\'t/g is a CRITICAL finding', async () => {
    const hits = await nemo009For('new-function.ts', [
      "const cleaned = raw.replace(/won't/g, ''); const f = new Function(payload);",
    ]);
    expect(hits).toHaveLength(1);
    expect(hits[0].name).toBe('Unsafe deserialization: new Function()');
    expect(hits[0].severity).toBe('critical');
  });

  it('JSON5.parse after /won\'t/g is a HIGH finding', async () => {
    const hits = await nemo009For('json5.ts', [
      "const cleaned = raw.replace(/won't/g, ''); const v = JSON5.parse(cleaned);",
    ]);
    expect(hits).toHaveLength(1);
    expect(hits[0].name).toBe('Unsafe deserialization: JSON5.parse');
    expect(hits[0].severity).toBe('high');
  });

  it('a regex with a quote on a template-literal line does not hide eval( on that line', async () => {
    const hits = await nemo009For('template-line.ts', [
      "const msg = `hello`; const c = raw.replace(/won't/g, ''); eval(payload);",
    ]);
    expect(hits).toHaveLength(1);
    expect(hits[0].name).toBe('Unsafe deserialization: eval()');
    expect(hits[0].severity).toBe('critical');
  });

  it('a regex with a backtick does not open a template that hides eval( on the next line', async () => {
    const hits = await nemo009For('backtick-next.ts', [
      'const c = raw.replace(/a`b/g, "");',
      'eval(payload);',
    ]);
    expect(hits).toHaveLength(1);
    expect(hits[0].line).toBe(2);
    expect(hits[0].severity).toBe('critical');
  });

  // String and comment suppression beside a regex literal is unchanged.
  it('eval( inside a single-quoted string after /won\'t/g stays suppressed', async () => {
    const hits = await nemo009For('string-after.ts', [
      "const cleaned = raw.replace(/won't/g, ''); const s = 'eval(payload)';",
    ]);
    expect(hits).toHaveLength(0);
  });

  it('eval( inside a double-quoted string after /won\'t/g stays suppressed', async () => {
    const hits = await nemo009For('dq-string-after.ts', [
      'const cleaned = raw.replace(/won\'t/g, ""); const s = "eval(payload)";',
    ]);
    expect(hits).toHaveLength(0);
  });

  it('eval( in a line comment after /won\'t/g stays suppressed', async () => {
    const hits = await nemo009For('comment-after.ts', [
      "const cleaned = raw.replace(/won't/g, ''); // eval(payload)",
    ]);
    expect(hits).toHaveLength(0);
  });

  it('eval( in a block comment after /won\'t/g stays suppressed', async () => {
    const hits = await nemo009For('block-after.ts', [
      "const cleaned = raw.replace(/won't/g, ''); /* eval(payload) */",
    ]);
    expect(hits).toHaveLength(0);
  });

  it('eval( spelled inside the regex body itself stays suppressed', async () => {
    const hits = await nemo009For('in-regex.ts', [
      String.raw`const re = /won't eval\(payload\)/g;`,
    ]);
    expect(hits).toHaveLength(0);
  });
});
