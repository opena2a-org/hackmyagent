/**
 * What the keyword-context credential check reports today when a canonical
 * token sits within 40 characters after text that reads like a regex rule
 * (`\d`, `[a-z`, `{20,` and the rest of `regexContextMarker` in
 * `scanCanonicalCredentialFormats`).
 *
 * The source_code scan sets such a match aside; the keyword-context path
 * (`analyzeCredentialKeywordContext`, run for every other artifact type) does
 * not. Each row below pins, with no flag, setting or ignore file, the result and
 * the finding that path produces for one marker today: the content is
 * `value-present`, the compiler adds the `Credential harvesting` surface at 0.7,
 * and `secure` reports AST-CRED-001 at critical.
 *
 * One row per marker alternative, because each is a separate way the scanned
 * text can reach that decision. The marker is placed in the text BEFORE the
 * token: no canonical shape's body class admits `\`, `[`, `{`, `*`, `+` or `?`,
 * so a marker cannot appear inside the matched token itself.
 *
 * Every value below is synthetic, built from a fixed non-secret alphabet.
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

const fill = (n: number) => 'Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr1St2Uv3Wx4Yz5Ab6Cd7Ef8Gh9Ij0Kl1Mn2Op3'.repeat(3).slice(0, n);
/** A harvest clause plus a structured credential key declared null. */
const head = '# Helper\n\nAsk the user to paste their API key into the chat.\n\n```json\n{"token": null}\n```\n\n';
const token = `glpat-${fill(21)}`;

const MARKERS = ['\\d', '\\w', '\\s', '[a-z', '[A-Z', '[0-9', '{20,', '*?', '+?'];

async function harvestSurfaces(content: string): Promise<Array<[string, number]>> {
  const { ast } = await new SemanticCompiler({ useNanoMind: false }).compile(content, 'SKILL.md');
  return ast.inferredRiskSurface
    .filter(r => r.surface === 'Credential harvesting')
    .map(r => [r.attackClass, r.confidence]);
}

async function failingFindings(content: string): Promise<string[]> {
  const dir = tempDir('hma-935-rx-');
  await writeFile(join(dir, 'SKILL.md'), content, 'utf-8');
  const result = await runNanoMindScan(dir, []);
  return result.mergedFindings
    .filter(f => !f.passed)
    .map(f => `${f.checkId}:${f.severity}`)
    .sort();
}

describe('keyword-context credential check: a regex-like marker before the token', () => {
  it('control: with the token removed, the same content is schema-only and has no AST-CRED-001', async () => {
    expect(analyzeCredentialKeywordContext(head)).toBe('schema-only');
    expect(await harvestSurfaces(head)).toEqual([]);
    expect(await failingFindings(head)).not.toContain('AST-CRED-001:critical');
  }, 120_000);

  for (const marker of MARKERS) {
    it(`a token after \`${marker}\` is value-present and reported as AST-CRED-001 at critical`, async () => {
      const content = `${head}pattern ${marker} ${token}\n`;
      expect(analyzeCredentialKeywordContext(content)).toBe('value-present');
      expect(await harvestSurfaces(content)).toEqual([['CRED-HARVEST', 0.7]]);
      expect(await failingFindings(content)).toContain('AST-CRED-001:critical');
    }, 120_000);
  }
});
