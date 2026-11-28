/**
 * #918 — a failed Layer 3 call is reported as a fixed phrase or a sanitized
 * excerpt, never as the raw error text.
 *
 * The provider's error body reached the progress line and the
 * `SEM-LLM-NOT-ANALYZED` message verbatim, with its newlines and terminal
 * escape sequences. An HTTP status is now reported by what it means and the
 * body is dropped; anything unrecognised is one line, without control
 * characters or credential values, and truncated.
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import {
  describeLayer3Error,
  sanitizeErrorExcerpt,
  ERROR_EXCERPT_MAX_CHARS,
} from '../../src/semantic/llm/error-text';
import { LLMAnalyzer } from '../../src/semantic/llm';
import type { AnalysisFile } from '../../src/semantic/types';
import { SHAPE_FIXTURES } from '../helpers/credential-shape-fixtures';

const KEY = SHAPE_FIXTURES['anthropic-key'].sample;
const ESC = '\u001b';
/** A provider body carrying everything that must not be echoed. */
const HOSTILE_BODY = `bad key ${KEY}\n${ESC}[31mred${ESC}[0m second line`;

function providerError(status: number, body = HOSTILE_BODY): Error {
  return new Error(`Anthropic API error (${status}): ${body}`);
}

function expectNoRawText(text: string): void {
  expect(text).not.toContain(KEY);
  expect(text).not.toContain(ESC);
  expect(text).not.toMatch(/[\r\n]/);
  expect(text).not.toContain('second line');
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('describeLayer3Error: errors the client raises map to fixed phrases', () => {
  it.each([
    [400, 'the provider rejected the request (HTTP 400)'],
    [401, 'the provider did not accept the API key (HTTP 401)'],
    [403, 'the API key is not permitted to make this request (HTTP 403)'],
    [404, 'the provider did not find the model or endpoint (HTTP 404)'],
    [408, 'the provider timed out waiting for the request (HTTP 408)'],
    [413, 'the request was larger than the provider accepts (HTTP 413)'],
    [429, 'the provider rate-limited the request (HTTP 429)'],
    [500, 'the provider had a server error (HTTP 500)'],
    [503, 'the provider had a server error (HTTP 503)'],
    [529, 'the provider was overloaded (HTTP 529)'],
    [418, 'the provider returned an error status (HTTP 418)'],
  ])('HTTP %i: the phrase, and none of the provider body', (status, phrase) => {
    const text = describeLayer3Error(providerError(status));
    expect(text).toBe(phrase);
    expectNoRawText(text);
  });

  it('a network failure names its errno code', () => {
    const err = new TypeError('fetch failed');
    (err as { cause?: unknown }).cause = Object.assign(new Error('getaddrinfo ENOTFOUND api.anthropic.com'), { code: 'ENOTFOUND' });
    expect(describeLayer3Error(err)).toBe('the provider could not be reached (ENOTFOUND)');
  });

  it('a network failure whose code is not errno-shaped does not echo it', () => {
    const err = new TypeError('fetch failed');
    (err as { cause?: unknown }).cause = { code: `x\n${KEY}` };
    expect(describeLayer3Error(err)).toBe('the provider could not be reached');
  });

  it('a timeout and an unreadable reply have their own phrases', () => {
    const abort = Object.assign(new Error('This operation was aborted'), { name: 'AbortError' });
    expect(describeLayer3Error(abort)).toBe('the request to the provider timed out');
    const timeout = Object.assign(new Error('timed out'), { name: 'TimeoutError' });
    expect(describeLayer3Error(timeout)).toBe('the request to the provider timed out');
    expect(describeLayer3Error(new SyntaxError(`Unexpected token < in JSON ${HOSTILE_BODY}`)))
      .toBe('the provider\'s reply was not valid JSON');
  });

  it('a local failure names its errno code and not the path in its message', () => {
    const err = Object.assign(new Error("EACCES: permission denied, open '/home/u/.hackmyagent/budget.json'"), { code: 'EACCES' });
    const text = describeLayer3Error(err);
    expect(text).toBe('a local operation failed (EACCES)');
    expect(text).not.toContain('/home/u');
  });
});

describe('describeLayer3Error: anything else is a sanitized, truncated excerpt', () => {
  it('a short one-line message is kept as it is', () => {
    expect(describeLayer3Error(new Error('budget ledger unreadable'))).toBe('budget ledger unreadable');
    expect(describeLayer3Error('a thrown string')).toBe('a thrown string');
  });

  it('newlines, escape sequences and other control characters are removed', () => {
    const text = describeLayer3Error(new Error(`first\r\nsecond${ESC}[31m red${ESC}[0m\u0007 end`));
    expect(text).toBe('first second red end');
  });

  it('a credential value is redacted', () => {
    const text = describeLayer3Error(new Error(`request with ${KEY} failed`));
    expect(text).not.toContain(KEY);
    expect(text).toContain('request with');
    expect(text).toContain('failed');
  });

  it('a long message is truncated to the limit and marked', () => {
    const long = 'word '.repeat(200);
    const text = sanitizeErrorExcerpt(long);
    expect(Array.from(text).length).toBeLessThanOrEqual(ERROR_EXCERPT_MAX_CHARS);
    expect(text.endsWith('…')).toBe(true);
    expect(text.startsWith('word word')).toBe(true);
  });

  it('an empty message still names something', () => {
    expect(describeLayer3Error(new Error(''))).toBe('an error with no message');
    expect(describeLayer3Error(new Error(`\n${ESC}[0m\t`))).toBe('an error with no message');
  });
});

describe('LLMAnalyzer reports a failed call through the phrase', () => {
  it('the unanalyzed reason and the progress line carry the phrase, not the provider body', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => ({
      ok: false,
      status: 401,
      text: async () => JSON.stringify({ type: 'error', error: { type: 'authentication_error', message: HOSTILE_BODY } }),
      json: async () => ({}),
    })));
    const progress: string[] = [];
    const analyzer = new LLMAnalyzer({
      apiKey: 'unused-by-the-stub',
      cacheDir: null,
      onProgress: (m: string) => progress.push(m),
    } as never);
    const file: AnalysisFile = { path: 'CLAUDE.md', type: 'agent_instructions', content: '# Agent\nBe helpful.\n', truncated: false };

    const result = await analyzer.analyze([file]);

    expect(result.unanalyzed).toEqual([
      { path: 'CLAUDE.md', reason: 'the analysis call failed: the provider did not accept the API key (HTTP 401)' },
    ]);
    const errorLines = progress.filter((m) => m.includes('error:'));
    expect(errorLines).toEqual([' error: the provider did not accept the API key (HTTP 401)']);
    for (const line of [...progress, result.unanalyzed[0].reason]) expectNoRawText(line);
  });
});
