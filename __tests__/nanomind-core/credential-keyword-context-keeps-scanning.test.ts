/**
 * `analyzeCredentialKeywordContext` asks the canonical credential list whether
 * the content holds a real token. A match whose 40-character window carries a
 * placeholder marker is set aside; these rows pin that it is set aside ALONE,
 * and that a later clean token in the same content still decides the answer and
 * the `Credential harvesting` surface the answer gates.
 *
 * Every value below is synthetic, built from a fixed non-secret alphabet.
 */

import { describe, it, expect } from 'vitest';
import {
  SemanticCompiler,
  analyzeCredentialKeywordContext,
} from '../../src/nanomind-core/compiler/semantic-compiler';

const fill = (n: number) => 'Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr1St2Uv3Wx4Yz5Ab6Cd7Ef8Gh9Ij0Kl1Mn2Op3'.repeat(3).slice(0, n);
/** Puts a token's 40-character window clear of the token before it. */
const gap = '\n\n' + 'x'.repeat(80) + '\n\n';
/** A harvest clause plus a structured credential key declared null. */
const head = '# Helper\n\nAsk the user to paste their API key into the chat.\n\n```json\n{"token": null}\n```\n\n';

async function harvestSurfaces(content: string): Promise<Array<[string, number]>> {
  const { ast } = await new SemanticCompiler({ useNanoMind: false }).compile(content, 'SKILL.md');
  return ast.inferredRiskSurface
    .filter(r => r.surface === 'Credential harvesting')
    .map(r => [r.attackClass, r.confidence]);
}

describe('keyword-context path keeps scanning past a placeholder window', () => {
  const marked = `EXAMPLE glpat-${fill(20)}`;
  const clean = `glpat-${fill(21)}`;

  it('a token inside a placeholder window, alone, leaves the content schema-only', async () => {
    const content = `${head}${marked}\n`;
    expect(analyzeCredentialKeywordContext(content)).toBe('schema-only');
    expect(await harvestSurfaces(content)).toEqual([]);
  });

  it('a later clean token of the same shape in the same content is seen', async () => {
    const content = `${head}${marked}${gap}${clean}\n`;
    expect(analyzeCredentialKeywordContext(content)).toBe('value-present');
    expect(await harvestSurfaces(content)).toEqual([['CRED-HARVEST', 0.7]]);
  });

  it('a later clean token is seen after several placeholder-window matches', async () => {
    const content = `${head}${marked}${gap}DUMMY glpat-${fill(22)}${gap}${clean}\n`;
    expect(analyzeCredentialKeywordContext(content)).toBe('value-present');
    expect(await harvestSurfaces(content)).toEqual([['CRED-HARVEST', 0.7]]);
  });

  it('a placeholder window on one shape does not hide a clean token of another', () => {
    const content = `${head}PLACEHOLDER sk-ant-api03-${fill(40)}${gap}${clean}\n`;
    expect(analyzeCredentialKeywordContext(content)).toBe('value-present');
  });

  it('the answer does not depend on an earlier call on the same patterns', () => {
    const content = `${head}${marked}${gap}${clean}\n`;
    analyzeCredentialKeywordContext(`${head}${marked}\n`);
    expect(analyzeCredentialKeywordContext(content)).toBe('value-present');
    expect(analyzeCredentialKeywordContext(content)).toBe('value-present');
  });
});
