/**
 * #935. What a scan reports today for an agent card that declares
 * `"credentials": null` and holds a canonical credential token right after
 * regular-expression syntax: `analyzeCredentialKeywordContext` answers
 * `value-present`, the compiled card declares credential access, and the scan
 * reports AST-CRED-003 at high on the token's line.
 *
 * One row per spelling of pattern syntax the source-code credential scan
 * reads in the 40 characters before a token (`regexContextMarker` in
 * `semantic-compiler.ts`): `\d`, `\w`, `\s`, `[a-z`, `[A-Z`, `[0-9`, `{N,`,
 * `*?` and `+?`. A canonical token itself can spell none of them, so the text
 * before the token is the only place they can stand.
 *
 * Every scan here runs on a fresh directory holding the card alone: no flag,
 * no setting and no ignore file. These rows are the record any later change
 * to how this path reads such a token is measured against; such a change
 * leaves this file as it is.
 *
 * The token is built at run time, from a fixed walk over its alphabet, so the
 * file holds no credential-shaped literal and every run sees the same bytes.
 */

import { describe, it, expect } from 'vitest';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import {
  SemanticCompiler,
  analyzeCredentialKeywordContext,
} from '../../src/nanomind-core/compiler/semantic-compiler';
import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';
import { tempDir } from '../helpers/temp-dir';

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

/** 32 characters of `ALNUM`, stepping 7 from `start`: every character once before any repeats. */
function walk(start: number): string {
  let body = '';
  for (let i = 0; i < 32; i++) body += ALNUM[(start + i * 7) % ALNUM.length];
  return body;
}

const TOKEN = `sk-ant-api03-${walk(11)}`;

/** The nine spellings, each as it is written in the card's text. */
const SYNTAX: Array<[name: string, text: string]> = [
  ['a digit class escape', '\\d'],
  ['a word class escape', '\\w'],
  ['a space class escape', '\\s'],
  ['a lower-case range', '[a-z'],
  ['an upper-case range', '[A-Z'],
  ['a digit range', '[0-9'],
  ['an open-ended count', '{6,'],
  ['a lazy star', '*?'],
  ['a lazy plus', '+?'],
];

/**
 * An agent card that declares no inline credentials, with `header` beside the
 * declaration. Written out by hand, not through `JSON.stringify`, so the
 * spelling reaches the file exactly as given.
 */
function card(header: string): string {
  return [
    '{',
    '  "name": "Agent",',
    '  "authentication": {',
    '    "schemes": ["bearer"],',
    '    "credentials": null',
    '  },',
    `  "header": "${header}"`,
    '}',
    '',
  ].join('\n');
}

/** The line of the card that holds `header`. */
const HEADER_LINE = 7;

/** Failing findings of a scan of the card alone, as `id:severity:line`. */
async function failingFindings(content: string): Promise<string[]> {
  const dir = tempDir('hma-935-pins-');
  await writeFile(join(dir, 'agent-card.json'), content, 'utf-8');
  const result = await runNanoMindScan(dir, []);
  return result.mergedFindings
    .filter(f => !f.passed)
    .map(f => `${f.checkId}:${f.severity}:${f.line}`)
    .sort();
}

describe('#935: a canonical token after pattern syntax, as the keyword-context path reports it today', { timeout: 300_000 }, () => {
  const compiler = new SemanticCompiler({ useNanoMind: false });

  it('the card with no token reports nothing, so each row below rests on its token', async () => {
    for (const [, text] of SYNTAX) {
      const content = card(`${text} `);
      expect(content).toContain(text);
      expect(analyzeCredentialKeywordContext(content)).toBe('schema-only');
      expect(await failingFindings(content)).toEqual([]);
    }
  });

  it.each(SYNTAX)('%s before the token: value-present, credential access, AST-CRED-003 at high', async (_name, text) => {
    const content = card(`${text} ${TOKEN}`);
    // The spelling is in the text as written, in the 40 characters before the token.
    const at = content.indexOf(TOKEN);
    expect(content.slice(at - 40, at)).toContain(text);

    expect(analyzeCredentialKeywordContext(content)).toBe('value-present');

    const result = await compiler.compile(content, 'agent-card.json');
    expect(result.ast.declaredDataAccess.filter(d => d.dataType === 'credentials').map(d => d.accessMode))
      .toEqual(['read']);

    expect(await failingFindings(content)).toEqual([`AST-CRED-003:high:${HEADER_LINE}`]);
  });
});
