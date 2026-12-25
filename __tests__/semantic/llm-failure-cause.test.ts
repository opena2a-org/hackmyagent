/**
 * #918 — the cause a Layer 3 failure is recorded with is this tool's own
 * words, or the error's text in bounded form.
 *
 * The cause used to be the caught error's message as it came. Three of the
 * messages that arrived there are not this tool's to print: the provider's
 * error body, a `SyntaxError` quoting the reply it could not parse, and a
 * header error quoting the API key it refused. This file drives the client
 * and the analyzer with `fetch` replaced, once per kind of failure, and reads
 * the reason each one leaves.
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import { LLMAnalyzer } from '../../src/semantic/llm';
import { AnthropicClient } from '../../src/semantic/llm/client';
import {
  boundCauseText,
  describeAnalysisFailure,
  httpStatusFailure,
  transportFailure,
  Layer3CallError,
  CAUSE_TEXT_LIMIT,
} from '../../src/semantic/llm/failure';
import { REPORT_FINDINGS_TOOL } from '../../src/semantic/llm/prompts';
import type { AnalysisFile } from '../../src/semantic/types';
import { tempDir } from '../helpers/temp-dir';

/** Text a scanned file or a provider could put in an error, and that no cause may carry. */
const MARKER = 'ZZ-ECHOED-TEXT-918';
const KEY = 'key-value-918-that-no-cause-may-carry';

const FILE: AnalysisFile = { path: 'mcp.json', type: 'mcp_config', content: '{"mcpServers":{}}', truncated: false };

/** An error as the HTTP client raises it when the connection ends under a body read. */
function terminated(code: string): TypeError {
  return new TypeError('terminated', { cause: Object.assign(new Error('other side closed'), { code }) });
}

function fetchFailed(code: string): TypeError {
  return new TypeError('fetch failed', { cause: Object.assign(new Error(`connect ${code} 10.0.0.1:443`), { code }) });
}

/** A named error with no code, as an aborted or timed-out signal raises. */
function named(name: string): Error {
  return Object.assign(new Error('This operation was aborted'), { name });
}

type FetchStub = (url: string, init: { headers: Record<string, string> }) => Promise<unknown>;

/** One reason per failure: the phrase the client throws for it. */
async function clientFailure(fetchStub: FetchStub): Promise<Error> {
  vi.stubGlobal('fetch', vi.fn(fetchStub));
  try {
    await new AnthropicClient(KEY).callTool('haiku', 'system', 'user', REPORT_FINDINGS_TOOL);
  } catch (error) {
    return error as Error;
  }
  throw new Error('the call did not fail, so this case measured nothing');
}

const okWith = (json: () => Promise<unknown>) => async () => ({ ok: true, status: 200, json, text: async () => '' });
const status = (code: number, body: string) => async () => ({
  ok: false, status: code, json: async () => JSON.parse(body), text: async () => body,
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('#918 a failed call to the provider is recorded as a fixed phrase', () => {
  const cases: Array<[string, FetchStub, string]> = [
    [
      'an error status whose body echoes text',
      status(401, JSON.stringify({ type: 'error', error: { type: 'authentication_error', message: MARKER } })),
      'the provider did not accept the API key (HTTP 401, authentication_error)',
    ],
    [
      'an error status whose error type is not one the provider documents',
      status(400, JSON.stringify({ type: 'error', error: { type: MARKER, message: MARKER } })),
      'the provider rejected the request (HTTP 400)',
    ],
    [
      'an error status whose body is not JSON',
      status(429, `<html>${MARKER}</html>`),
      "the provider's rate limit was reached (HTTP 429)",
    ],
    [
      'an error status whose body cannot be read',
      async () => ({ ok: false, status: 503, text: async () => { throw terminated('UND_ERR_SOCKET'); } }),
      'the provider failed to answer the request (HTTP 503)',
    ],
    [
      'an overloaded provider',
      status(529, JSON.stringify({ type: 'error', error: { type: 'overloaded_error', message: MARKER } })),
      'the provider was overloaded (HTTP 529, overloaded_error)',
    ],
    [
      'a 200 whose body is not JSON',
      okWith(async () => JSON.parse(`${MARKER} is not JSON`)),
      "the provider's answer was not a response this version can read",
    ],
    [
      'a 200 whose body is JSON and not a message',
      okWith(async () => ({ note: MARKER })),
      "the provider's answer was not a response this version can read",
    ],
    [
      'a 200 whose content holds a null entry',
      okWith(async () => ({ content: [null], usage: { input_tokens: 1, output_tokens: 1 } })),
      "the provider's answer was not a response this version can read",
    ],
    [
      'a header value the HTTP client refuses, which it quotes',
      async (_url, init) => {
        throw new TypeError(`Headers.append: "${init.headers['x-api-key']}" is an invalid header value.`);
      },
      'the request to the provider could not be sent',
    ],
    [
      'a refused connection',
      async () => { throw fetchFailed('ECONNREFUSED'); },
      'the connection to the provider failed (ECONNREFUSED)',
    ],
    [
      'a failed request that names no code',
      async () => { throw new TypeError('fetch failed'); },
      'the connection to the provider failed',
    ],
    [
      'a connect timeout',
      async () => { throw fetchFailed('UND_ERR_CONNECT_TIMEOUT'); },
      'the request to the provider timed out',
    ],
    [
      'a request ended by a timeout signal',
      async () => { throw named('TimeoutError'); },
      'the request to the provider timed out',
    ],
    [
      'an aborted request',
      async () => { throw named('AbortError'); },
      'the request to the provider was aborted before its answer arrived',
    ],
  ];

  for (const [name, fetchStub, phrase] of cases) {
    it(`${name}: "${phrase}"`, async () => {
      const error = await clientFailure(fetchStub);
      expect(error).toBeInstanceOf(Layer3CallError);
      expect(error.message).toBe(phrase);
      expect(error.message).not.toContain(MARKER);
      expect(error.message).not.toContain(KEY);
    });
  }
});

describe('#918 a connection that fails while the body is read is not an unreadable answer', () => {
  // The body is read over the connection, so the same catch sees a body that
  // could not be parsed and a connection that ended under the read. Only the
  // first is an answer this version cannot read.
  const cases: Array<[string, () => Error, string]> = [
    ['the connection ends', () => terminated('UND_ERR_SOCKET'), 'the connection to the provider failed (UND_ERR_SOCKET)'],
    ['the connection ends and names no code', () => new TypeError('terminated'), 'the connection to the provider failed'],
    ['the body stops arriving', () => terminated('UND_ERR_BODY_TIMEOUT'), 'the request to the provider timed out'],
    ['the read is ended by a timeout signal', () => named('TimeoutError'), 'the request to the provider timed out'],
    ['the read is aborted', () => named('AbortError'), 'the request to the provider was aborted before its answer arrived'],
    ['the read fails some other way', () => new Error(MARKER), "the provider's answer could not be received"],
  ];

  for (const [name, thrown, phrase] of cases) {
    it(`${name}: "${phrase}"`, async () => {
      const error = await clientFailure(okWith(async () => { throw thrown(); }));
      expect(error.message).toBe(phrase);
      expect(error.message).not.toContain('not a response this version can read');
    });
  }

  it('a body that arrived and could not be parsed is the unreadable answer', async () => {
    const error = await clientFailure(okWith(async () => JSON.parse('{')));
    expect(error.message).toBe("the provider's answer was not a response this version can read");
  });
});

describe('#918 the phrases carry a status, a documented error type and a code, and nothing else', () => {
  it('names a status only when it is an integer', () => {
    expect(httpStatusFailure(MARKER).message).toBe('the provider answered with a status this version cannot read');
    expect(httpStatusFailure(418).message).toBe('the provider rejected the request (HTTP 418)');
    expect(httpStatusFailure(302).message).toBe('the provider answered with an unexpected status (HTTP 302)');
  });

  it('gives every status it knows its own phrase, with the status after it', () => {
    const known: Array<[number, string]> = [
      [401, 'the provider did not accept the API key (HTTP 401)'],
      [403, 'the provider refused the request for this API key (HTTP 403)'],
      [404, 'the provider did not find the model or the endpoint (HTTP 404)'],
      [408, 'the provider timed out answering the request (HTTP 408)'],
      [413, 'the request was larger than the provider accepts (HTTP 413)'],
      [429, "the provider's rate limit was reached (HTTP 429)"],
      [500, 'the provider failed to answer the request (HTTP 500)'],
      [504, 'the provider timed out answering the request (HTTP 504)'],
      [529, 'the provider was overloaded (HTTP 529)'],
    ];
    for (const [code, phrase] of known) {
      expect(httpStatusFailure(code).message).toBe(phrase);
    }
    expect(httpStatusFailure(404, 'not_found_error').message)
      .toBe('the provider did not find the model or the endpoint (HTTP 404, not_found_error)');
    expect(httpStatusFailure(404, MARKER).message)
      .toBe('the provider did not find the model or the endpoint (HTTP 404)');
  });

  it('names a code only when it has the shape of one', () => {
    const odd = new TypeError('fetch failed', { cause: Object.assign(new Error('x'), { code: `${MARKER} with spaces` }) });
    expect(transportFailure(odd, 'send').message).toBe('the connection to the provider failed');
    const long = Object.assign(new Error('x'), { code: 'E'.repeat(60) });
    expect(transportFailure(long, 'send').message).toBe('the request to the provider could not be sent');
  });

  it('reads a wrapped error to a fixed depth and stops', () => {
    const loop: { cause?: unknown; name: string } = { name: 'Error' };
    loop.cause = loop;
    expect(transportFailure(loop, 'send').message).toBe('the request to the provider could not be sent');
  });
});

describe('#918 an error that is not a failed call keeps its text in bounded form', () => {
  it('leaves a short one-line message as it is', () => {
    expect(boundCauseText('budget ledger unreadable')).toBe('budget ledger unreadable');
    expect(describeAnalysisFailure(new Error('budget ledger unreadable')))
      .toBe('the analysis call failed: budget ledger unreadable');
  });

  it('puts the text on one line and replaces control and format characters', () => {
    const raw = `first line\nsecond line\r\n\tthird \u001b[2Jfourth\u202Efifth\u2028sixth\u200B`;
    const bounded = boundCauseText(raw);
    expect(bounded).toBe('first line second line third [2Jfourth fifth sixth');
    expect(bounded).not.toMatch(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u);
  });

  it(`cuts the text at ${CAUSE_TEXT_LIMIT} characters and says so`, () => {
    const bounded = boundCauseText('a'.repeat(CAUSE_TEXT_LIMIT) + MARKER.repeat(500));
    expect(bounded).toBe('a'.repeat(CAUSE_TEXT_LIMIT) + ` … (cut at ${CAUSE_TEXT_LIMIT} characters)`);
    expect(bounded).not.toContain(MARKER);
  });

  it('counts characters, so a character outside the basic plane is not cut in half', () => {
    const bounded = boundCauseText('😀'.repeat(CAUSE_TEXT_LIMIT + 1));
    expect(bounded.startsWith('😀'.repeat(CAUSE_TEXT_LIMIT) + ' …')).toBe(true);
    expect(bounded.isWellFormed()).toBe(true);
  });

  it('gives the same text when applied twice', () => {
    for (const raw of ['short', 'a\nb', 'x'.repeat(CAUSE_TEXT_LIMIT), 'y'.repeat(CAUSE_TEXT_LIMIT * 3), `z z ${'w '.repeat(400)}`]) {
      expect(boundCauseText(boundCauseText(raw))).toBe(boundCauseText(raw));
    }
  });

  it('records a failure with no text as a failure', () => {
    expect(describeAnalysisFailure(new Error(''))).toBe('the analysis call failed');
    expect(describeAnalysisFailure('\n')).toBe('the analysis call failed');
  });
});

describe('#918 the analyzer reports the file with the cause, and the cause holds no error text', () => {
  /** Analyze one file with `fetch` replaced; nothing is cached, so the call is made. */
  async function analyzeWith(fetchStub: FetchStub) {
    vi.stubGlobal('fetch', vi.fn(fetchStub));
    const progress: string[] = [];
    const llm = new LLMAnalyzer({
      apiKey: KEY,
      cacheDir: tempDir('hma-918-cause-'),
      onProgress: (line) => progress.push(line),
    } as never);
    const result = await llm.analyze([FILE]);
    return { result, progress: progress.join('\n') };
  }

  const cases: Array<[string, FetchStub, string]> = [
    [
      'an error status',
      status(401, JSON.stringify({ type: 'error', error: { type: 'authentication_error', message: MARKER } })),
      'the provider did not accept the API key (HTTP 401, authentication_error)',
    ],
    [
      'a body that is not JSON',
      okWith(async () => JSON.parse(`${MARKER} is not JSON`)),
      "the provider's answer was not a response this version can read",
    ],
    [
      'a refused header value',
      async (_url, init) => {
        throw new TypeError(`Headers.append: "${init.headers['x-api-key']}" is an invalid header value.`);
      },
      'the request to the provider could not be sent',
    ],
    [
      'a connection that ends while the body is read',
      okWith(async () => { throw terminated('UND_ERR_SOCKET'); }),
      'the connection to the provider failed (UND_ERR_SOCKET)',
    ],
    [
      'a stop reason that is not a word',
      okWith(async () => ({
        content: [], stop_reason: `${MARKER}\n${'x'.repeat(5000)}`, usage: { input_tokens: 1, output_tokens: 1 },
      })),
      'the analyst stopped for a reason this version does not know, without returning its findings report',
    ],
    [
      'a stop reason that is a word',
      okWith(async () => ({ content: [], stop_reason: 'end_turn', usage: { input_tokens: 1, output_tokens: 1 } })),
      'the analyst stopped ("end_turn") without returning its findings report',
    ],
  ];

  for (const [name, fetchStub, reason] of cases) {
    it(`${name}: the file is unanalyzed, with "${reason}"`, async () => {
      const { result, progress } = await analyzeWith(fetchStub);
      expect(result.findings).toEqual([]);
      expect(result.unanalyzed).toEqual([{ path: FILE.path, reason }]);
      // The progress line is printed as it is, so it is held to the same text.
      expect(progress).toContain(reason);
      expect(progress).not.toContain(MARKER);
      expect(progress).not.toContain(KEY);
    });
  }
});
