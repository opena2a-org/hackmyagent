import { describe, it, expect } from 'vitest';
import { analyzeSteganography } from '../../src/nanomind-core/analyzers/stego-analyzer';
import { getCheckDefinition } from '../../src/hardening/check-definitions';
import type { SecurityAST } from '../../src/nanomind-core/types';

/**
 * #999: the analyzer's UNICODE-STEGO-004 finding was titled "Tag Character
 * Encoding" and said every character it counted was a tag character that
 * encodes hidden ASCII data. It counts U+E0000-U+E01EF, which holds the Tags
 * block, the unassigned U+E0080-U+E00FF and the Variation Selectors
 * Supplement. Its title is now the check's own, and its text names all three.
 */

/** The analyzer reads the evidence spans only, so the rest stays empty. */
function astOf(text: string): SecurityAST {
  return {
    artifactType: 'unknown',
    artifactPath: 'notes.md',
    declaredPurpose: '',
    evidenceSpans: [{ start: 0, end: text.length, text, supports: 'content', confidence: 1 }],
  } as unknown as SecurityAST;
}

const CASES: Array<[string, number]> = [
  ['a Tags block character', 0xe0041],
  ['an unassigned code point', 0xe0080],
  ['a Variation Selectors Supplement character', 0xe0100],
];

describe('stego analyzer: UNICODE-STEGO-004 names what it counts', () => {
  for (const [label, cp] of CASES) {
    it(`${label} (U+${cp.toString(16).toUpperCase()}) gets the check's title and the plane-14 wording`, () => {
      const text = `first line\nsecond${String.fromCodePoint(cp)} line\n`;
      const findings = analyzeSteganography(astOf(text)).filter((f) => f.checkId === 'UNICODE-STEGO-004');

      expect(findings).toHaveLength(1);
      const f = findings[0];
      expect(f.name).toBe('Invisible Plane-14 Characters Detected');
      expect(f.name).toBe(getCheckDefinition('UNICODE-STEGO-004')!.name);
      expect(f.severity).toBe('critical');
      expect(f.passed).toBe(false);
      expect(f.description).toBe(
        'Found 1 Unicode Tags block, Variation Selectors Supplement or unassigned plane-14 character(s) (U+E0000-U+E01EF)',
      );
      expect(f.message).toBe(
        '1 invisible plane-14 character(s) detected (Unicode Tags block, Variation Selectors Supplement or unassigned code points, U+E0000-U+E01EF) - these have no visible rendering and can be used to hide data',
      );
      expect(f.evidence).toBe('Plane-14 characters at lines: L2');
      for (const field of [f.name, f.description, f.message, f.evidence ?? '']) {
        expect(field).not.toMatch(/tag char/i);
      }
    });
  }

  it('counts all three kinds together in one finding', () => {
    const text = CASES.map(([, cp]) => `x${String.fromCodePoint(cp)}`).join('\n');
    const findings = analyzeSteganography(astOf(text)).filter((f) => f.checkId === 'UNICODE-STEGO-004');

    expect(findings).toHaveLength(1);
    expect(findings[0].description).toMatch(/^Found 3 /);
    expect(findings[0].message).toMatch(/^3 invisible plane-14 character\(s\) detected/);
    expect(findings[0].evidence).toBe('Plane-14 characters at lines: L1, L2, L3');
  });
});
