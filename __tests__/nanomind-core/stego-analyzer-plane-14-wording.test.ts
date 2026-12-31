/**
 * #999: the UNICODE-STEGO-004 finding the semantic analyzer adds carries the
 * title of the check's definition, and its text names the three kinds of
 * plane-14 code point the analyzer reads in U+E0000-U+E01EF: the Tags block,
 * the Variation Selectors Supplement and unassigned code points.
 *
 * The finding was titled "Tag Character Encoding" and said "Unicode tag
 * characters detected - these encode hidden ASCII data" for every one of
 * them, a variation selector or an unassigned code point included.
 */
import { describe, it, expect } from 'vitest';
import { analyzeSteganography } from '../../src/nanomind-core/analyzers/stego-analyzer';
import { getCheckDefinition } from '../../src/hardening/check-definitions';
import type { SecurityAST } from '../../src/nanomind-core/types';

const CHECK = 'UNICODE-STEGO-004';

/** An AST whose one evidence span is `text`, as the compiler hands it over. */
function astOf(text: string): SecurityAST {
  return {
    artifactType: 'unknown',
    artifactPath: 'settings.conf',
    artifactSize: Buffer.byteLength(text),
    contentHash: '',
    declaredPurpose: '',
    declaredCapabilities: [],
    declaredConstraints: [],
    declaredDataAccess: [],
    inferredCapabilities: [],
    inferredRiskSurface: [],
    intentClassification: 'unknown',
    intentConfidence: 0,
    dependsOn: [],
    governedBy: [],
    evidenceSpans: [{ text }],
    signature: '',
    modelVersion: '',
    compiledAt: '',
  } as unknown as SecurityAST;
}

/** The code points on the second line of a two-line text. */
function plane14Findings(codePoints: number[]) {
  const text = `name = "plain"\nvalue = "a${codePoints.map((cp) => String.fromCodePoint(cp)).join('')}b"\n`;
  return analyzeSteganography(astOf(text)).filter((f) => f.checkId === CHECK);
}

const hex = (cp: number): string => `U+${cp.toString(16).toUpperCase()}`;

const KINDS: ReadonlyArray<readonly [string, number[]]> = [
  ['the Tags block (U+E0000-E007F)', [0xe0000, 0xe0001, 0xe0041, 0xe007f]],
  ['the Variation Selectors Supplement (U+E0100-E01EF)', [0xe0100, 0xe0101, 0xe01ef]],
  ['unassigned code points (U+E0080-E00FF)', [0xe0080, 0xe00ff]],
];

describe('UNICODE-STEGO-004 from the semantic analyzer: title and text', () => {
  it.each(KINDS)('%s: the finding carries the title of the definition', (_kind, codePoints) => {
    const found = plane14Findings(codePoints);
    expect(found).toHaveLength(1);
    const title = getCheckDefinition(CHECK)!.name;
    expect(title).toBe('Invisible Plane-14 Characters Detected');
    expect(found[0].name).toBe(title);
  });

  it.each(KINDS)('%s: the text names the three kinds and the range read', (_kind, codePoints) => {
    const [f] = plane14Findings(codePoints);
    const n = codePoints.length;
    expect(f.description).toBe(
      `Found ${n} invisible plane-14 character(s) (Unicode Tags block, Variation Selectors Supplement or unassigned code points, U+E0000-U+E01EF)`,
    );
    expect(f.message).toBe(
      `${n} invisible plane-14 character(s) detected (Unicode Tags block, Variation Selectors Supplement or unassigned code points, U+E0000-U+E01EF) - these have no visible rendering and can encode hidden data`,
    );
    expect(f.evidence).toBe(`Plane-14 characters at lines: ${codePoints.map((cp) => `${hex(cp)} at L2`).join(', ')}`);
    for (const text of [f.name, f.description, f.message, f.evidence ?? '']) {
      expect(text).not.toMatch(/tag char|hidden ASCII/i);
    }
  });

  it.each(KINDS)('%s: the verdict is what it was', (_kind, codePoints) => {
    const [f] = plane14Findings(codePoints);
    expect(f.severity).toBe('critical');
    expect(f.passed).toBe(false);
    expect(f.category).toBe('unicode-stego');
    expect(f.attackClass).toBe('UNICODE-STEGO');
    expect(f.confidence).toBe(0.95);
    expect(f.fixable).toBe(false);
    expect(f.file).toBe('settings.conf');
  });

  it('the text uses the words of the definition for the three kinds', () => {
    const description = getCheckDefinition(CHECK)!.description;
    const [f] = plane14Findings([0xe0041]);
    for (const words of ['Unicode Tags block', 'Variation Selectors Supplement', 'unassigned']) {
      expect(description).toContain(words);
      expect(f.message).toContain(words);
      expect(f.description).toContain(words);
    }
  });

  it('the evidence lists the first five code points, each with its line', () => {
    const codePoints = [0xe0041, 0xe0080, 0xe0100, 0xe0042, 0xe01ef, 0xe0043, 0xe0044];
    const [f] = plane14Findings(codePoints);
    expect(f.description).toContain('Found 7 invisible plane-14 character(s)');
    expect(f.evidence).toBe(
      'Plane-14 characters at lines: U+E0041 at L2, U+E0080 at L2, U+E0100 at L2, U+E0042 at L2, U+E01EF at L2',
    );
  });
});
