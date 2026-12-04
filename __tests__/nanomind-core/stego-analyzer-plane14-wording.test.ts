import { describe, it, expect } from 'vitest';
import { analyzeSteganography } from '../../src/nanomind-core/analyzers/stego-analyzer';
import type { SecurityAST } from '../../src/nanomind-core/types';

// #999 — the analyzer called every UNICODE-STEGO-004 code point a "tag
// character" encoding ASCII. Its range holds the Tags block, unassigned code
// points and the Variation Selectors Supplement, as the scanner's title and
// description say.
function astFor(text: string): SecurityAST {
  return {
    artifactPath: 'sample.ts',
    artifactType: 'source_code',
    evidenceSpans: [{ start: 0, end: text.length, text, supports: 'test' }],
    declaredPurpose: '',
  } as unknown as SecurityAST;
}

describe('stego analyzer: UNICODE-STEGO-004 wording', () => {
  const samples: Array<[string, number]> = [
    ['Tags block', 0xe0041],
    ['unassigned', 0xe0080],
    ['Variation Selectors Supplement', 0xe0100],
  ];

  for (const [label, cp] of samples) {
    it(`names the three kinds of plane-14 code point for a ${label} character`, () => {
      const findings = analyzeSteganography(astFor(`const z = "t${String.fromCodePoint(cp)}";\n`));
      const stego004 = findings.filter((f) => f.checkId === 'UNICODE-STEGO-004');

      expect(stego004.length).toBe(1);
      expect(stego004[0].name).toBe('Invisible Plane-14 Characters Detected');
      expect(stego004[0].severity).toBe('critical');
      expect(stego004[0].passed).toBe(false);
      for (const text of [stego004[0].description, stego004[0].message]) {
        expect(text).toContain('Unicode Tags block, Variation Selectors Supplement or unassigned code points');
        expect(text).not.toMatch(/tag characters?\b|hidden ASCII/i);
      }
    });
  }
});
