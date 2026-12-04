// The redaction table's `openai-key` rule, `sk-[a-zA-Z0-9]{32,}`, as the
// default branch applies it today: every `sk-` value with a body of 32 or more
// alphanumerics is replaced by `[REDACTED_OPENAI_KEY]` and recorded as the
// `openai-key` shape, whatever the body is made of.
//
// Each case below is a way the scanned text could shape such a value: how many
// distinct characters its body uses (one, two, six, seven, many), which case
// or digits they are, how long the body is on either side of 47/48, what sits
// in front of it, and what sits next to it. Each is checked at every boundary
// that uses the table: the shape pass with its shape ids, the daemon boundary,
// the report boundary with its shape ids and its origin map, and `emitFinding`.
// No flag, setting or ignore file is involved; the redactor reads none.
//
// Every value is synthetic, built from fixed strings. None is or ever was a
// live credential.

import { describe, it, expect } from 'vitest';
import {
  redactCredentialShapesReporting,
  redactSecretsForNanoMind,
  redactSecretsForReportReporting,
  redactSecretsForReportWithOrigins,
} from '../../src/nanomind-core/security/defense-in-depth';
import { emitFinding } from '../../src/hardening/finding-emit';
import type { SecurityFindingDraft } from '../../src/hardening/security-check';

const MARKER = '[REDACTED_OPENAI_KEY]';

/** `unit` repeated and cut to `n` characters. */
const repeatTo = (unit: string, n: number) => unit.repeat(Math.ceil(n / unit.length)).slice(0, n);

/** Body makers, each named by what the body is made of. */
const BODIES: ReadonlyArray<{ name: string; make: (n: number) => string }> = [
  { name: 'one lower-case letter', make: n => repeatTo('x', n) },
  { name: 'one upper-case letter', make: n => repeatTo('X', n) },
  { name: 'one digit', make: n => repeatTo('0', n) },
  { name: 'two characters', make: n => repeatTo('ab', n) },
  { name: 'six lower-case letters', make: n => repeatTo('abcdef', n) },
  { name: 'six of mixed case and digits', make: n => repeatTo('aB3dE5', n) },
  { name: 'seven characters', make: n => repeatTo('abcdefg', n) },
  { name: 'a low-distinct head and a varied tail', make: n => repeatTo('x', n - 10) + 'Ab3Cd4Ef5G' },
  { name: 'many characters', make: n => repeatTo('Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr1St2Uv3Wx4Yz5', n) },
];

/** Body lengths on both sides of the 32 floor's band and the 47/48 edge. */
const LENGTHS = [32, 33, 40, 46, 47, 48, 64] as const;

/** Text around the value, as a scanned file could hold it. */
const CARRIERS: ReadonlyArray<{ name: string; wrap: (value: string) => string }> = [
  { name: 'prose', wrap: v => `Deployment note: pass ${v} to the uploader before running it.\n` },
  { name: 'a quoted assignment', wrap: v => `const client = new Client({ apiKey: "${v}" });\n` },
  { name: 'an env line', wrap: v => `OPENAI_API_KEY=${v}\n` },
  { name: 'a JSON value', wrap: v => `{"value": "${v}"}\n` },
  { name: 'inline code', wrap: v => `Use \`${v}\` in the example.\n` },
  { name: 'a line the value starts', wrap: v => `${v}\n` },
  { name: 'a word glued in front', wrap: v => `disk${v.slice(2)} is the volume\n` },
];

function draftOf(text: string): SecurityFindingDraft {
  return {
    checkId: 'TEST-SK-LOW-DISTINCT',
    name: 'name',
    description: text,
    category: 'credentials',
    severity: 'high',
    passed: false,
    message: text,
    fixable: false,
  } as unknown as SecurityFindingDraft;
}

/** Every boundary that uses the table removes `value` from `text` and names `openai-key`. */
function expectRedactedEverywhere(text: string, value: string, why: string): void {
  const shapePass = redactCredentialShapesReporting(text);
  expect(shapePass.text, `${why}: shape pass`).not.toContain(value);
  expect(shapePass.text, `${why}: shape pass marker`).toContain(MARKER);
  expect(shapePass.shapes, `${why}: shape pass ids`).toContain('openai-key');

  const daemon = redactSecretsForNanoMind(text);
  expect(daemon, `${why}: daemon boundary`).not.toContain(value);

  const report = redactSecretsForReportReporting(text);
  expect(report.text, `${why}: report boundary`).not.toContain(value);
  // The marker is not checked here: in a quoted assignment the report
  // boundary's name-gated rule replaces it in turn. The id still records it.
  expect(report.shapes, `${why}: report boundary ids`).toContain('openai-key');

  const mapped = redactSecretsForReportWithOrigins(text);
  expect(mapped.text, `${why}: origin map`).toBe(report.text);

  const emitted = emitFinding(draftOf(text));
  expect(JSON.stringify(emitted), `${why}: emitted finding`).not.toContain(value);
  expect(emitted.redactionStatus, `${why}: emitted status`).toBe('applied');
  expect(emitted.redactedShapes, `${why}: emitted ids`).toContain('openai-key');
}

describe('openai-key redaction of sk- values, by body make-up and length', () => {
  for (const { name, make } of BODIES) {
    for (const length of LENGTHS) {
      it(`a ${length}-character body of ${name} is redacted in every carrier`, () => {
        const body = make(length);
        expect(body).toMatch(new RegExp(`^[a-zA-Z0-9]{${length}}$`));
        const value = `sk-${body}`;
        for (const carrier of CARRIERS) {
          expectRedactedEverywhere(carrier.wrap(value), body, carrier.name);
        }
      });
    }
  }

  it('the distinct-character counts are the ones the names say', () => {
    const distinct = (s: string) => new Set(s).size;
    const counts = Object.fromEntries(BODIES.map(b => [b.name, distinct(b.make(40))]));
    expect(counts).toEqual({
      'one lower-case letter': 1,
      'one upper-case letter': 1,
      'one digit': 1,
      'two characters': 2,
      'six lower-case letters': 6,
      'six of mixed case and digits': 6,
      'seven characters': 7,
      'a low-distinct head and a varied tail': 11,
      'many characters': 36,
    });
  });

  it('the prose carrier is replaced by the marker alone, the rest left as written', () => {
    for (const length of [32, 47, 48]) {
      const text = `Deployment note: pass sk-${'x'.repeat(length)} to the uploader before running it.\n`;
      const expected = `Deployment note: pass ${MARKER} to the uploader before running it.\n`;
      expect(redactCredentialShapesReporting(text)).toEqual({ text: expected, shapes: ['openai-key'] });
      expect(redactSecretsForReportReporting(text)).toEqual({ text: expected, shapes: ['openai-key'] });
      expect(redactSecretsForNanoMind(text)).toBe(expected);
    }
  });
});

describe('openai-key redaction of an sk- value beside another one', () => {
  const varied = (n: number) => repeatTo('Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr1St2Uv3Wx4Yz5', n);

  for (const length of [32, 40, 47]) {
    it(`a ${length}-character low-distinct value, then a varied one on the same line`, () => {
      const low = `sk-${'x'.repeat(length)}`;
      const real = `sk-${varied(length)}`;
      const text = `first ${low} then ${real} end\n`;
      expectRedactedEverywhere(text, low.slice(3), 'the low-distinct value');
      expectRedactedEverywhere(text, real.slice(3), 'the varied value');
      expect(redactCredentialShapesReporting(text).text).toBe(`first ${MARKER} then ${MARKER} end\n`);
    });

    it(`a varied ${length}-character value, then a low-distinct one on the same line`, () => {
      const real = `sk-${varied(length)}`;
      const low = `sk-${'0'.repeat(length)}`;
      const text = `first ${real} then ${low} end\n`;
      expectRedactedEverywhere(text, real.slice(3), 'the varied value');
      expectRedactedEverywhere(text, low.slice(3), 'the low-distinct value');
      expect(redactCredentialShapesReporting(text).text).toBe(`first ${MARKER} then ${MARKER} end\n`);
    });

    it(`a ${length}-character low-distinct value on the line above a varied one`, () => {
      const low = `sk-${'X'.repeat(length)}`;
      const real = `sk-${varied(length)}`;
      const text = `OPENAI_API_KEY=${low}\nOPENAI_API_KEY_2=${real}\n`;
      expectRedactedEverywhere(text, low.slice(3), 'the low-distinct value');
      expectRedactedEverywhere(text, real.slice(3), 'the varied value');
    });
  }
});
