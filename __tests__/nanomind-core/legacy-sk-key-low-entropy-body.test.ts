/**
 * #935 part 7. The legacy `sk-` shape (a body of 48 or more alphanumerics) is
 * reported today whatever the body holds, including a body of one repeated
 * character. These rows pin that behaviour, one row for each way the content
 * of a file could shape that body, at the check id and severity the default
 * branch gives each finding today. They hold no flag, setting or ignore file.
 *
 * Every row is a body of six or fewer distinct characters, so each is a
 * finding that a low-entropy guard on this band would affect. The controls at
 * the end are bodies that no such guard may touch.
 */

import { describe, it, expect } from 'vitest';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { scanCanonicalCredentialFormatsForTest } from '../../src/nanomind-core/compiler/semantic-compiler';
import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';
import { tempDir } from '../helpers/temp-dir';

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const fill = (unit: string, n: number) => unit.repeat(Math.ceil(n / unit.length)).slice(0, n);

const carrier = (key: string) => `const openai = "${key}";\n`;
const labels = (content: string) => scanCanonicalCredentialFormatsForTest(content).map(h => h.label);

async function failingFindings(content: string): Promise<string[]> {
  const dir = tempDir('hma-935-7-');
  await writeFile(join(dir, 'index.js'), content, 'utf-8');
  const result = await runNanoMindScan(dir, []);
  return result.mergedFindings
    .filter(f => !f.passed)
    .map(f => `${f.checkId}:${f.severity}`)
    .sort();
}

describe('#935 part 7: a low-entropy body of 48 or more is reported today', { timeout: 300_000 }, () => {
  const rows: Array<[string, string]> = [
    ['48 x', `sk-${'x'.repeat(48)}`],
    ['49 x', `sk-${'x'.repeat(49)}`],
    ['120 x', `sk-${'x'.repeat(120)}`],
    ['48 of one digit', `sk-${'0'.repeat(48)}`],
    ['48 of one upper-case letter', `sk-${'A'.repeat(48)}`],
    ['47 x and one other character', `sk-${'x'.repeat(47)}y`],
    ['one other character and 47 x', `sk-y${'x'.repeat(47)}`],
    ['six distinct characters, repeated', `sk-${fill('abc123', 48)}`],
    ['six distinct characters, repeated to 100', `sk-${fill('abc123', 100)}`],
    ['two characters alternating', `sk-${fill('ab', 64)}`],
  ];
  for (const [name, key] of rows) {
    it(`${name}: reported as the legacy key, critical`, async () => {
      expect(labels(carrier(key))).toEqual(['OpenAI legacy key']);
      expect(await failingFindings(carrier(key))).toContain('AST-CRED-003:critical');
    });
  }

  const carriers: Array<[string, (key: string) => string]> = [
    ['a line that calls itself a mask', key => `// mask\nconst openai = "${key}";\n`],
    ['a variable named for a blank', key => `const blank = "${key}";\n`],
    ['a key in a JSON value', key => `{"apiKey": "${key}"}\n`],
    ['a key in an environment line', key => `OPENAI_API_KEY=${key}\n`],
  ];
  for (const [name, make] of carriers) {
    it(`${name} does not change the report of 48 x`, async () => {
      const content = make(`sk-${'x'.repeat(48)}`);
      expect(labels(content)).toEqual(['OpenAI legacy key']);
      expect(await failingFindings(content)).toContain('AST-CRED-003:critical');
    });
  }
});

describe('#935 part 7: bodies that stay reported', { timeout: 300_000 }, () => {
  it('seven distinct characters in 48 is reported as the legacy key', () => {
    expect(labels(carrier(`sk-${fill('abc1234', 48)}`))).toEqual(['OpenAI legacy key']);
  });

  it('a body of all 62 alphanumerics is reported as the legacy key, critical', async () => {
    const content = carrier(`sk-${fill(ALNUM, 48)}`);
    expect(labels(content)).toEqual(['OpenAI legacy key']);
    expect(await failingFindings(content)).toContain('AST-CRED-003:critical');
  });

  it('a long run of x with a varied tail is reported as the legacy key', () => {
    expect(labels(carrier(`sk-${'x'.repeat(30)}${fill(ALNUM, 30)}`))).toEqual(['OpenAI legacy key']);
  });
});
