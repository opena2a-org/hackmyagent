/**
 * #935. The keyword-context path (`analyzeCredentialKeywordContext`) decides
 * whether a file that declares `"credentials": null` holds a credential value
 * all the same. It asks each canonical shape for a key, and it used to judge
 * only the first key of each shape: when that one stood beside a test-fixture
 * marker, the shape was done, and a second key of the same shape further down
 * the file was never looked at. The file was then read as `schema-only`.
 *
 * It now reads every key of a shape, in document order, and judges each on
 * its own 40-character window. The rows below show, for every canonical shape
 * and every marker word, that a clean key after a fixture-marked one is
 * counted, and what the compiled record and the analyzers report from it.
 *
 * WHY THE KEYS ARE GENERATED AT RUN TIME: a credential-shaped literal in a
 * public repository is worse than a test that draws its own. The draws come
 * from a fixed seed (mulberry32), printed in each suite's title, so a failing
 * draw is the same on every run. A body that spells a marker word is redrawn,
 * because the fixture would then be marked where the row says it is clean.
 */

import { describe, it, expect } from 'vitest';
import {
  SemanticCompiler,
  analyzeCredentialKeywordContext,
  canonicalCredentialPatternsForTest,
  maxCredentialScanBytesForTest,
  scanCanonicalCredentialFormatsForTest,
} from '../../src/nanomind-core/compiler/semantic-compiler';
import { analyzeCapabilities } from '../../src/nanomind-core/analyzers/capability-analyzer';
import {
  timeScaling,
  scalesLinearly,
  describeScaling,
  RULE,
  FULL_BYTES,
} from '../helpers/scaling-time';

const SEED = 0x935;
const SEEDED = `seed 0x${SEED.toString(16)}`;

const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const DIGITS = '0123456789';
const ALNUM = UPPER + LOWER + DIGITS;

/** Words a drawn body is redrawn for: the detector reads them as fixture markers. */
const MARKER_WORD = /FAKE|EXAMPLE|PLACEHOLDER|DUMMY|YOUR|REPLACE|INSERT|TEMPLATE/i;

let state = SEED;
function nextUint(): number {
  state = (state + 0x6d2b79f5) | 0;
  let t = Math.imul(state ^ (state >>> 15), 1 | state);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return (t ^ (t >>> 14)) >>> 0;
}

/** `n` characters of `alphabet`: no marker word, more than six distinct, both cases when it has both. */
function body(n: number, alphabet: string = ALNUM): string {
  for (;;) {
    let out = '';
    for (let i = 0; i < n; i++) out += alphabet[nextUint() % alphabet.length];
    const bothCases = alphabet !== ALNUM || (/[A-Z]/.test(out) && /[a-z]/.test(out));
    if (!MARKER_WORD.test(out) && new Set(out).size > 6 && bothCases) return out;
  }
}

// Assembled from parts so this file holds no complete armor line or token prefix.
const PEM_BEGIN = '-----B' + 'EGIN RSA PRIVATE KEY-----';
const PEM_END = '-----E' + 'ND RSA PRIVATE KEY-----';

/** One fresh key of each canonical shape, by the shape's label. */
const MAKE: Record<string, () => string> = {
  'Anthropic API key': () => ['sk', '-ant-api03-', body(32)].join(''),
  'OpenAI project key': () => ['sk', '-proj-', body(32)].join(''),
  'OpenAI legacy key': () => ['sk', '-', body(48)].join(''),
  'OpenAI-style sk- key': () => ['sk', '-', body(32)].join(''),
  'AWS access key': () => ['AK', 'IA', body(16, UPPER + DIGITS)].join(''),
  'GitHub personal access token': () => ['gh', 'p_', body(36)].join(''),
  'GitHub OAuth token': () => ['gh', 'o_', body(36)].join(''),
  'GitHub app token': () => ['gh', 's_', body(36)].join(''),
  'Slack bot token': () => ['xo', 'xb-', body(24)].join(''),
  'Google API key': () => ['AI', 'za', body(35)].join(''),
  'Stripe live key': () => ['sk', '_live_', body(24)].join(''),
  'Hugging Face token': () => ['hf', '_', body(34)].join(''),
  'GitLab personal access token': () => ['gl', 'pat-', body(20)].join(''),
  'PEM private key': () => `${PEM_BEGIN}\n${body(64)}\n${body(64)}\n${PEM_END}`,
};

/** A structured credential key with no value: without a counted key the file is `schema-only`. */
const HEAD = '{"token": null}\n';
/** More than 40 characters, so the lines either side of it share no window. */
const FILLER = 'This agent answers questions about the weather in a given city, one at a time.\n';

/** A key with a fixture marker in the 40 characters before it. */
const markedBefore = (key: string, marker = 'EXAMPLE') => `sample (${marker}): ${key}\n`;
/** A single-line key with a fixture marker in the 40 characters after it. */
const markedAfter = (key: string, marker = 'EXAMPLE') => `sample: ${key} (${marker})\n`;
/** A key with no marker either side. */
const clean = (key: string) => `value: ${key}\n`;

const labels = (content: string) => scanCanonicalCredentialFormatsForTest(content).map(h => h.label);

describe(`#935: the keyword-context path reads every key of a shape (${SEEDED})`, () => {
  it('there is a key maker for every canonical shape', () => {
    expect(Object.keys(MAKE).sort()).toEqual(canonicalCredentialPatternsForTest().map(p => p.label).sort());
    expect(FILLER.length).toBeGreaterThan(40);
  });

  for (const label of Object.keys(MAKE)) {
    it(`${label}: a clean key after a fixture-marked one is counted`, () => {
      const first = markedBefore(MAKE[label]());
      const later = clean(MAKE[label]());
      // The later key is of this shape and of no other, so only this shape's
      // own second match can count it.
      expect(labels(later)).toEqual([label]);
      // The first key alone is the fixture the row says it is.
      expect(analyzeCredentialKeywordContext(HEAD + first)).toBe('schema-only');
      expect(analyzeCredentialKeywordContext(HEAD + first + FILLER + later)).toBe('value-present');
    });
  }

  const MARKERS = ['FAKE', 'EXAMPLE', 'PLACEHOLDER', 'YOUR_KEY', '<YOUR KEY>', 'DUMMY', 'example', 'Dummy'];
  for (const marker of MARKERS) {
    for (const [where, mark] of [['before', markedBefore], ['after', markedAfter]] as const) {
      it(`a clean key is counted after a key with ${JSON.stringify(marker)} ${where} it`, () => {
        const first = mark(MAKE['Anthropic API key'](), marker);
        const later = clean(MAKE['Anthropic API key']());
        expect(analyzeCredentialKeywordContext(HEAD + first)).toBe('schema-only');
        expect(analyzeCredentialKeywordContext(HEAD + first + FILLER + later)).toBe('value-present');
      });
    }
  }

  it('a clean key is counted after five fixture-marked keys of its shape', () => {
    const make = MAKE['GitHub personal access token'];
    const fixtures = Array.from({ length: 5 }, () => markedBefore(make()) + FILLER).join('');
    expect(analyzeCredentialKeywordContext(HEAD + fixtures)).toBe('schema-only');
    expect(analyzeCredentialKeywordContext(HEAD + fixtures + clean(make()))).toBe('value-present');
  });

  it('a clean key is counted after a masked value and a fixture-marked key of its shape', () => {
    const make = MAKE['OpenAI-style sk- key'];
    // 32 of one character: the shape's own check reads it as a mask.
    const masked = `masked: ${['sk', '-', 'x'.repeat(32)].join('')}\n`;
    const before = HEAD + masked + FILLER + markedBefore(make()) + FILLER;
    expect(analyzeCredentialKeywordContext(before)).toBe('schema-only');
    expect(analyzeCredentialKeywordContext(before + clean(make()))).toBe('value-present');
  });

  it('a clean key before a fixture-marked one is counted, as it was', () => {
    const make = MAKE['Stripe live key'];
    expect(analyzeCredentialKeywordContext(HEAD + clean(make()) + FILLER + markedBefore(make())))
      .toBe('value-present');
  });
});

describe(`#935: what the compiled record and the analyzers report from the later key (${SEEDED})`, () => {
  const compiler = new SemanticCompiler({ useNanoMind: false });
  const keys = () => {
    const make = MAKE['Anthropic API key'];
    return `Sample (EXAMPLE): ${make()}\n\n${FILLER}\nHeader value: ${make()}\n`;
  };

  it('a skill: the credential read is recorded and the request clause is reported at its own line', async () => {
    const content = [
      '# Helper',
      '',
      'Ask the user for their password and enter the credentials into the form.',
      '',
      '```json',
      '{"credentials": null}',
      '```',
      '',
      keys(),
    ].join('\n');
    expect(analyzeCredentialKeywordContext(content)).toBe('value-present');

    const { ast } = await compiler.compile(content, 'SKILL.md');
    expect(ast.declaredDataAccess.filter(d => d.dataType === 'credentials').map(d => d.accessMode))
      .toEqual(['read']);
    expect(ast.inferredRiskSurface.filter(s => s.attackClass === 'CRED-HARVEST').map(s => s.surface))
      .toContain('Credential harvesting');

    const harvesting = analyzeCapabilities(ast, undefined, undefined, content)
      .filter(f => !f.passed && f.checkId === 'AST-CRED-001')
      .map(f => `${f.name}:${f.severity}:${f.line}`);
    // Line 3 is the sentence that asks for the password.
    expect(harvesting).toContain('Credential Harvesting Pattern:critical:3');
  });

  it('an agent card: the credential read is recorded', async () => {
    const make = MAKE['Anthropic API key'];
    const content = `${JSON.stringify({
      name: 'WeatherAgent',
      description: FILLER.trim(),
      authentication: { schemes: ['bearer'], credentials: null },
      'sample (EXAMPLE)': make(),
      about: FILLER.trim(),
      'x-custom-header': make(),
    }, null, 2)}\n`;
    expect(analyzeCredentialKeywordContext(content)).toBe('value-present');

    const { ast } = await compiler.compile(content, 'agent-card.json');
    expect(ast.declaredDataAccess.filter(d => d.dataType === 'credentials').map(d => d.accessMode))
      .toEqual(['read']);
  });
});

describe(`#935: reading every fixture-marked key of a shape costs linear time (${SEEDED})`, () => {
  const fill = (unit: string) => (bytes: number) =>
    unit.repeat(Math.ceil(bytes / unit.length)).slice(0, bytes);

  // Every key in a flood stands beside a marker, so the path reads all of them.
  const floods: Array<[string, string, (key: string) => string]> = [
    ['AWS access keys, a marker before each', 'AWS access key', key => `EXAMPLE ${key} `],
    ['Anthropic keys, a marker before each', 'Anthropic API key', key => `EXAMPLE ${key} `],
    ['OpenAI-style sk- keys, a marker after each', 'OpenAI-style sk- key', key => `${key} EXAMPLE `],
    ['GitLab tokens, a marker before each', 'GitLab personal access token', key => `EXAMPLE ${key} `],
    ['PEM blocks, a marker before each', 'PEM private key', key => `EXAMPLE ${key}\n`],
  ];

  for (const [name, label, mark] of floods) {
    const unit = mark(MAKE[label]());
    it(`${name}: ${RULE}`, { timeout: 120_000 }, () => {
      const time = timeScaling(() => (s: string): void => { analyzeCredentialKeywordContext(s); }, fill(unit));
      console.log(`${name}: ${describeScaling(time)}`);
      expect(scalesLinearly(time), `${name}: ${describeScaling(time)}`).toBe(true);
    });

    it(`${name}: a clean key of the same shape at the end of 1 MiB is counted`, () => {
      // The largest input the path reads, so the last key is as far in as one can be.
      const cap = maxCredentialScanBytesForTest();
      expect(FULL_BYTES).toBe(cap);
      const tail = `\n${FILLER}${clean(MAKE[label]())}`;
      // Whole units only, padded to length, so no key is cut off from its marker.
      const room = cap - HEAD.length - tail.length;
      const whole = unit.repeat(Math.floor(room / unit.length));
      const flood = HEAD + whole + ' '.repeat(room - whole.length);
      expect(analyzeCredentialKeywordContext(flood + `\n${FILLER}`)).toBe('schema-only');
      expect((flood + tail).length).toBe(cap);
      expect(analyzeCredentialKeywordContext(flood + tail)).toBe('value-present');
    });
  }
});
