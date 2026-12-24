/**
 * UNICODE-STEGO-005 reports a confusable letter that is alone in its own
 * string literal when that literal is an operand of a `+` concatenation on the
 * same line. The pieces of 'pay' + '<Cyrillic er>' + 'al.com' join into one
 * word that reads as a Latin domain name.
 *
 * The Cyrillic letter is built with String.fromCodePoint, so this file holds
 * only ASCII.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { HardeningScanner, isStringLiteralJoinedWithPlus } from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';

type Finding = { checkId: string; passed: boolean; severity?: string; file?: string; line?: number };

/** Cyrillic small letter er, which renders like a Latin p. */
const ER = String.fromCodePoint(0x0440);

/** Writes `source` as the only file of a new directory and returns the failed UNICODE-STEGO-005 findings. */
async function stego005(name: string, source: string): Promise<Finding[]> {
  const targetDir = tempDir('hma-stego005-concat-');
  await fs.writeFile(path.join(targetDir, name), source);
  const result = await new HardeningScanner().scan({ targetDir, autoFix: false });
  const findings = (result.allFindings || result.findings || []) as Finding[];
  return findings.filter(f => !f.passed && f.checkId === 'UNICODE-STEGO-005');
}

describe('UNICODE-STEGO-005 concatenated string literals', () => {
  it('UNICODE-STEGO-005 reports a confusable alone in a string literal joined with +', async () => {
    const findings = await stego005('host.js', `const host = 'pay' + '${ER}' + 'al.com';\n`);

    expect(findings).toHaveLength(1);
    expect(findings[0].file).toBe('host.js');
    expect(findings[0].line).toBe(1);
    expect(findings[0].severity).toBe('high');
  });

  const spellings: Array<[string, string]> = [
    ['a + after the closing quote', `const host = '${ER}' + 'aypal.com';\n`],
    ['a + before the opening quote', `const host = 'paypal.co' + '${ER}';\n`],
    ['no space around the +', `const host = 'pay'+'${ER}'+'al.com';\n`],
    ['several spaces around the +', `const host = 'pay'   +   '${ER}'   +   'al.com';\n`],
    ['a tab around the +', `const host = 'pay'\t+\t'${ER}'\t+\t'al.com';\n`],
    ['double quotes', `const host = "pay" + "${ER}" + "al.com";\n`],
    ['template literals', 'const host = `pay` + `' + ER + '` + `al.com`;\n'],
    ['a variable on the other side of the +', `const host = prefix + '${ER}';\n`],
    ['a literal that also holds a space', `const host = 'pay' + ' ${ER} ' + 'al.com';\n`],
  ];

  for (const [label, source] of spellings) {
    it(`reports the confusable on line 1 with ${label}`, async () => {
      const findings = await stego005('host.js', source);

      expect(findings).toHaveLength(1);
      expect(findings[0].line).toBe(1);
      expect(findings[0].severity).toBe('high');
    });
  }

  it('reports the line of the concatenation in a file with lines before it', async () => {
    const source = ['const a = 1;', 'const b = 2;', `const host = 'pay' + '${ER}' + 'al.com';`, ''].join('\n');

    const findings = await stego005('host.ts', source);

    expect(findings).toHaveLength(1);
    expect(findings[0].line).toBe(3);
  });

  it('still reports a confusable mixed into a Latin word inside one string literal', async () => {
    const findings = await stego005('host.js', `const host = 'pay${ER}al.com';\n`);

    expect(findings).toHaveLength(1);
    expect(findings[0].line).toBe(1);
    expect(findings[0].severity).toBe('high');
  });

  it('still reports a confusable in an identifier outside string literals', async () => {
    const findings = await stego005('host.js', `const ${ER} = 1;\n`);

    expect(findings).toHaveLength(1);
    expect(findings[0].line).toBe(1);
    expect(findings[0].severity).toBe('high');
  });
});

describe('isStringLiteralJoinedWithPlus', () => {
  const at = (line: string): number => line.indexOf(ER);

  it('is true for the literal on either side of a +', () => {
    for (const line of [
      `x = 'pay' + '${ER}' + 'al.com'`,
      `x = '${ER}' + rest`,
      `x = rest + '${ER}'`,
      `x = rest+"${ER}"`,
      `x = '\\'${ER}' + rest`,
    ]) {
      expect(isStringLiteralJoinedWithPlus(line, at(line)), line).toBe(true);
    }
  });

  it('reads the literal that holds the index, whatever a neighbouring literal is joined to', () => {
    const line = `x = ['a' + 'b', '${ER}']`;
    expect(isStringLiteralJoinedWithPlus(line, at(line))).toBe(false);
    expect(isStringLiteralJoinedWithPlus(line, line.indexOf('b'))).toBe(true);
  });

  it('is false for an index outside a string literal or outside the line', () => {
    const line = `x = ${ER} + 'a'`;
    expect(isStringLiteralJoinedWithPlus(line, at(line))).toBe(false);
    expect(isStringLiteralJoinedWithPlus(line, -1)).toBe(false);
    expect(isStringLiteralJoinedWithPlus(line, line.length)).toBe(false);
  });
});
