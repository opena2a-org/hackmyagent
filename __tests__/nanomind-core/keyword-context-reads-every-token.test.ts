/**
 * #935. `analyzeCredentialKeywordContext` answers `value-present` when the
 * content holds a canonical credential token outside a test-fixture window
 * (`FAKE`, `EXAMPLE`, `PLACEHOLDER`, `YOUR_`, `<YOUR`, `DUMMY` within 40
 * characters of the token). It judged one token per shape, the first, and let
 * that one answer for every later token of the shape. These rows hold it to
 * judging each token on its own: the answer for a file is the same wherever
 * in the file a token stands.
 *
 * The rows cover every canonical shape (the list is read from the compiler,
 * so a shape added there without a token here fails the first row), the
 * compiled result for an agent card, and the time the pass takes on 1 MiB of
 * tokens that each sit in a fixture window.
 *
 * WHY THE TOKENS ARE BUILT AT RUN TIME: a credential-shaped literal in a
 * public repository is worse than a test that builds its own. Nothing here is
 * drawn at random: each body is a fixed walk over its alphabet, so a failing
 * row is the same on every run.
 */

import { describe, it, expect } from 'vitest';
import {
  SemanticCompiler,
  analyzeCredentialKeywordContext,
  canonicalCredentialPatternsForTest,
  maxCredentialScanBytesForTest,
} from '../../src/nanomind-core/compiler/semantic-compiler';
import {
  FULL_BYTES,
  RULE,
  describeScaling,
  scalesLinearly,
  timeScaling,
} from '../helpers/scaling-time';

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const UPPER_DIGIT = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';

/** The words the fixture window reads, as the compiler spells them. */
const FIXTURE_WORD = /FAKE|EXAMPLE|PLACEHOLDER|YOUR_|<YOUR|DUMMY/;

/**
 * `n` characters of `alphabet`, starting at `start` and stepping 7 each time.
 * 7 shares no factor with either alphabet's length, so the walk visits every
 * character before it repeats: both letter cases, and far more than the six
 * distinct characters a mask has.
 */
function walk(alphabet: string, n: number, start: number): string {
  let body = '';
  for (let i = 0; i < n; i++) body += alphabet[(start + i * 7) % alphabet.length];
  return body;
}

// Assembled from parts so this file holds no complete armor line.
const PEM_BEGIN = '-----B' + 'EGIN PRIVATE KEY-----';
const PEM_END = '-----E' + 'ND PRIVATE KEY-----';

/** One token of each canonical shape; `start` makes two tokens of a shape differ. */
const TOKEN: Record<string, (start: number) => string> = {
  'Anthropic API key': s => `sk-ant-api03-${walk(ALNUM, 32, s)}`,
  'OpenAI project key': s => `sk-proj-${walk(ALNUM, 32, s)}`,
  'OpenAI legacy key': s => `sk-${walk(ALNUM, 48, s)}`,
  'OpenAI-style sk- key': s => `sk-${walk(ALNUM, 32, s)}`,
  'AWS access key': s => `AKIA${walk(UPPER_DIGIT, 16, s)}`,
  'GitHub personal access token': s => `ghp_${walk(ALNUM, 36, s)}`,
  'GitHub OAuth token': s => `gho_${walk(ALNUM, 36, s)}`,
  'GitHub app token': s => `ghs_${walk(ALNUM, 36, s)}`,
  'Slack bot token': s => `xoxb-${walk(ALNUM, 24, s)}`,
  'Google API key': s => `AIza${walk(ALNUM, 35, s)}`,
  'Stripe live key': s => `sk_live_${walk(ALNUM, 24, s)}`,
  'Hugging Face token': s => `hf_${walk(ALNUM, 34, s)}`,
  'GitLab personal access token': s => `glpat-${walk(ALNUM, 20, s)}`,
  'PEM private key': s => `${PEM_BEGIN}\n${walk(ALNUM, 64, s)}\n${PEM_END}`,
};

const LABELS = canonicalCredentialPatternsForTest().map(p => p.label);

/** Longer than the 40 characters a fixture window reaches, and spells none of its words. */
const NOTE = 'This card lists the schemes the agent accepts, in the order it tries them, and nothing else.';

/**
 * An agent card that declares no inline credentials, with `fields` beside the
 * declaration. A field named `example` puts its value in a fixture window; a
 * field named `header` or `noteN` does not.
 */
function card(fields: Record<string, string>): string {
  return JSON.stringify(
    { name: 'Agent', authentication: { schemes: ['bearer'], credentials: null }, ...fields },
    null,
    2,
  );
}

describe('#935: the keyword-context path judges every canonical token on its own', () => {
  it('has a token for every canonical shape, and no token spells a fixture word', () => {
    expect(Object.keys(TOKEN).sort()).toEqual([...LABELS].sort());
    for (const label of LABELS) {
      for (const start of [0, 11, 23, 31]) {
        expect(TOKEN[label](start).toUpperCase(), `${label} at ${start}`).not.toMatch(FIXTURE_WORD);
      }
    }
    expect(NOTE.toUpperCase()).not.toMatch(FIXTURE_WORD);
    expect(NOTE.length).toBeGreaterThan(40);
  });

  it.each(LABELS)('%s: a token after a fixture-window token of the same shape is a present value', label => {
    const inWindow = TOKEN[label](0);
    const later = TOKEN[label](11);
    // The fixture-window token alone leaves the card's own declaration standing.
    expect(analyzeCredentialKeywordContext(card({ example: inWindow }))).toBe('schema-only');
    // The later token alone is a present value.
    expect(analyzeCredentialKeywordContext(card({ note: NOTE, header: later }))).toBe('value-present');
    // Both in one file, in either order: the later token is read.
    expect(analyzeCredentialKeywordContext(card({ example: inWindow, note: NOTE, header: later })))
      .toBe('value-present');
    expect(analyzeCredentialKeywordContext(card({ header: later, note: NOTE, example: inWindow })))
      .toBe('value-present');
  });

  it.each(LABELS)('%s: a token after three fixture-window tokens of the same shape is a present value', label => {
    const content = card({
      example: TOKEN[label](0),
      example_two: TOKEN[label](11),
      example_three: TOKEN[label](23),
      note: NOTE,
      header: TOKEN[label](31),
    });
    expect(analyzeCredentialKeywordContext(content)).toBe('value-present');
  });

  it.each(LABELS)('%s: a file whose every token sits in a fixture window keeps its declaration', label => {
    const content = card({
      example: TOKEN[label](0),
      note: NOTE,
      example_two: TOKEN[label](11),
    });
    expect(analyzeCredentialKeywordContext(content)).toBe('schema-only');
  });

  it('the pass leaves each shape ready for the next content', () => {
    // A global regex keeps its position between calls unless it is reset. The
    // same answers twice over, on contents of different lengths, show it is.
    for (let round = 0; round < 2; round++) {
      for (const label of LABELS) {
        const later = TOKEN[label](11);
        expect(analyzeCredentialKeywordContext(card({ example: TOKEN[label](0), note: NOTE, header: later })), label)
          .toBe('value-present');
        expect(analyzeCredentialKeywordContext(card({ header: later })), label).toBe('value-present');
      }
    }
  });
});

describe('#935: the compiled agent card carries the later token', () => {
  const compiler = new SemanticCompiler({ useNanoMind: false });
  const label = 'Anthropic API key';

  it('a card with a fixture-window token and a later token declares credential access', async () => {
    const content = card({ example: TOKEN[label](0), note: NOTE, header: TOKEN[label](11) });
    const result = await compiler.compile(content, 'agent-card.json');
    expect(result.ast.declaredDataAccess.filter(d => d.dataType === 'credentials').map(d => d.accessMode))
      .toEqual(['read']);
  });

  it('the same card with the later token alone declares the same access', async () => {
    const content = card({ note: NOTE, header: TOKEN[label](11) });
    const result = await compiler.compile(content, 'agent-card.json');
    expect(result.ast.declaredDataAccess.filter(d => d.dataType === 'credentials').map(d => d.accessMode))
      .toEqual(['read']);
  });

  it('the same card with the fixture-window token alone declares none', async () => {
    const content = card({ example: TOKEN[label](0), note: NOTE });
    const result = await compiler.compile(content, 'agent-card.json');
    expect(result.ast.declaredDataAccess.filter(d => d.dataType === 'credentials')).toEqual([]);
  });
});

describe(`#935: reading every token costs linear time (${RULE})`, { timeout: 300_000 }, () => {
  /** `n` characters of one fixture-window token per line: every match is read and passed. */
  const flood = (label: string) => (n: number) => {
    const line = `example: ${TOKEN[label](0)}\n`;
    return line.repeat(Math.ceil(n / line.length)).slice(0, n);
  };

  it('times the largest content the credential patterns read', () => {
    expect(FULL_BYTES).toBe(maxCredentialScanBytesForTest());
  });

  it.each(LABELS)('%s: 1 MiB of fixture-window tokens', label => {
    const input = flood(label);
    // No token outside a window and no structured credential key.
    expect(analyzeCredentialKeywordContext(input(4096))).toBe('no-structured');
    const time = timeScaling(() => content => { analyzeCredentialKeywordContext(content); }, input);
    expect(scalesLinearly(time), `${label}: ${describeScaling(time)}`).toBe(true);
  });
});
