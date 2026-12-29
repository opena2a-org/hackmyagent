/**
 * Why a Layer 3 call produced no answer, in words this tool wrote (#918).
 *
 * The cause of a `SEM-LLM-NOT-ANALYZED` record used to be the caught error's
 * own message. That text is not this tool's: a provider error body, a
 * `SyntaxError` quoting the reply it could not parse, and a header error
 * quoting the header value it refused (the API key) all arrived in the
 * record, at any length, with any character in them.
 *
 * So a failure of the call to the provider maps to a fixed phrase. Only an
 * HTTP status, an error type from the provider's published list and an
 * error code of a fixed shape are carried into it. Any other failure is
 * local to this machine (the cache, the budget record), and its text is kept
 * in bounded form: see `boundCauseText`.
 */

/** The most characters of an error's own text a cause carries. */
export const CAUSE_TEXT_LIMIT = 200;

const CUT_MARKER = ` … (cut at ${CAUSE_TEXT_LIMIT} characters)`;

/**
 * Whitespace, control characters, format characters (the bidi controls and
 * the zero-width characters among them) and the Unicode line separators.
 */
const UNPRINTABLE_RUN = /[\s\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu;

/**
 * An error's own text, made safe to carry in a record: one line, with every
 * run of whitespace, control and format characters replaced by one space,
 * and cut at `CAUSE_TEXT_LIMIT` characters with a marker that says so.
 *
 * Text already in this form is returned unchanged, so applying it twice
 * gives the same text as applying it once.
 */
export function boundCauseText(text: string): string {
  const oneLine = text.replace(UNPRINTABLE_RUN, ' ').trim();
  const chars = Array.from(oneLine);
  if (chars.length <= CAUSE_TEXT_LIMIT) return oneLine;
  return chars.slice(0, CAUSE_TEXT_LIMIT).join('').trimEnd() + CUT_MARKER;
}

/** The error types the provider documents. No other value is carried into a cause. */
const PROVIDER_ERROR_TYPES = new Set([
  'invalid_request_error',
  'authentication_error',
  'billing_error',
  'permission_error',
  'not_found_error',
  'request_too_large',
  'rate_limit_error',
  'api_error',
  'timeout_error',
  'overloaded_error',
]);

/** The codes with which the HTTP client and the socket layer report a timeout. */
const TIMEOUT_CODES = new Set([
  'UND_ERR_CONNECT_TIMEOUT',
  'UND_ERR_HEADERS_TIMEOUT',
  'UND_ERR_BODY_TIMEOUT',
  'ETIMEDOUT',
  'ESOCKETTIMEDOUT',
]);

/** The shape of a system or HTTP client error code, such as `ECONNRESET`. */
const ERROR_CODE_SHAPE = /^[A-Z][A-Z0-9_]{2,39}$/;

const UNREADABLE_ANSWER = "the provider's answer was not a response this version can read";

/**
 * A failed call to the provider. Its message is one of the fixed phrases
 * built in this module, never the text of the error that caused it.
 */
export class Layer3CallError extends Error {
  constructor(phrase: string) {
    super(phrase);
    this.name = 'Layer3CallError';
  }
}

/**
 * What an error status means, in fixed words. Each phrase is a whole string:
 * the status and the error type are joined to it in one place, below, and
 * nowhere else.
 */
const STATUS_PHRASES: ReadonlyMap<number, string> = new Map([
  [401, 'the provider did not accept the API key'],
  [403, 'the provider refused the request for this API key'],
  [404, 'the provider did not find the model or the endpoint'],
  [408, 'the provider timed out answering the request'],
  [413, 'the request was larger than the provider accepts'],
  [429, "the provider's rate limit was reached"],
  [504, 'the provider timed out answering the request'],
  [529, 'the provider was overloaded'],
]);

function statusPhrase(status: number): string {
  const known = STATUS_PHRASES.get(status);
  if (known !== undefined) return known;
  if (status >= 500) return 'the provider failed to answer the request';
  if (status >= 400) return 'the provider rejected the request';
  return 'the provider answered with an unexpected status';
}

/** The provider answered with an error status. */
export function httpStatusFailure(status: unknown, errorType?: unknown): Layer3CallError {
  if (typeof status !== 'number' || !Number.isInteger(status)) {
    return new Layer3CallError('the provider answered with a status this version cannot read');
  }
  const type = typeof errorType === 'string' && PROVIDER_ERROR_TYPES.has(errorType) ? `, ${errorType}` : '';
  const phrase = statusPhrase(status);
  return new Layer3CallError(`${phrase} (HTTP ${status}${type})`);
}

/** The provider answered, and the answer is not a message this version can read. */
export function unreadableAnswerFailure(): Layer3CallError {
  return new Layer3CallError(UNREADABLE_ANSWER);
}

const OVER_REQUEST_LIMIT = /^the request holds more than the \d+ bytes the provider is asked to read whole, so it was not sent$/;

/**
 * The request holds more bytes than the provider is asked to read whole, so
 * it was not sent. `limit` is this tool's own number. The phrase names no
 * size of the request, so every request one file is too long for gives the
 * same cause; the caller, which knows the file, adds the file's size.
 */
export function overRequestLimitFailure(limit: number): Layer3CallError {
  return new Layer3CallError(
    `the request holds more than the ${limit} bytes the provider is asked to read whole, so it was not sent`,
  );
}

const NOT_SHOWN = /^the provider has not shown that it reads a request of this size \(up to \d+ tokens with the answer; it showed \d+\), so it was not sent$/;

const NOT_READ_WHOLE = /, so the file may not have been read whole$/;

/**
 * The provider did not say what context window the model was loaded with, so
 * this tool cannot say that all of the request was read.
 */
export function contextWindowUnknownFailure(): Layer3CallError {
  return new Layer3CallError(
    'the provider did not say what context window the model was loaded with, so the file may not have been read whole',
  );
}

/**
 * The request was sent, and the context window the model was loaded with is
 * smaller than the request, its answer and the template may need. `limit`
 * and `windowTokens` are whole numbers this tool computed or read as numbers.
 */
export function overLoadedWindowFailure(limit: number, windowTokens: number): Layer3CallError {
  return new Layer3CallError(
    `the request holds more than the ${limit} bytes a context window of ${windowTokens} tokens has room for, `
    + 'so the file may not have been read whole',
  );
}

/** The answer does not say how many tokens of the request the model read. */
export function promptCountMissingFailure(): Layer3CallError {
  return new Layer3CallError(
    'the provider did not say how many tokens of the request the model read, so the file may not have been read whole',
  );
}

/**
 * The model read fewer tokens of the request than one for every
 * `bytesPerToken` bytes that were sent, which is the fewest a whole read
 * counts. `bytesPerToken` is this tool's own number. The phrase names no size
 * and no count, so every request of one file gives the same cause; the
 * caller, which knows the file, adds the file's size.
 */
export function promptCountUnderFloorFailure(bytesPerToken: number): Layer3CallError {
  return new Layer3CallError(
    `the model read fewer tokens of the request than one for every ${bytesPerToken} bytes sent, `
    + 'so the file may not have been read whole',
  );
}

/**
 * The model read `promptTokens` tokens of the request, which leaves less than
 * the answer's room in a context window of `windowTokens` tokens: the request
 * filled the window.
 */
export function promptFilledWindowFailure(promptTokens: number, windowTokens: number): Layer3CallError {
  return new Layer3CallError(
    `the model read ${promptTokens} tokens of the request, which with the answer is more than its context window of `
    + `${windowTokens} tokens, so the file may not have been read whole`,
  );
}

/**
 * The request was not sent: with one token for each of its bytes, the chat
 * template's allowance and the answer's room it can be `atMostTokens` tokens,
 * and the provider's count for a sizing request has shown, in this run, that
 * it reads `shownTokens`. Both are whole numbers this tool computed or read
 * as numbers.
 */
export function requestNotShownFailure(atMostTokens: number, shownTokens: number): Layer3CallError {
  return new Layer3CallError(
    `the provider has not shown that it reads a request of this size (up to ${atMostTokens} tokens with the answer; `
    + `it showed ${shownTokens}), so it was not sent`,
  );
}

/**
 * The answer was given, and the sizing request sent after it showed
 * `shownTokens`, which the request, at up to `atMostTokens` tokens with its
 * answer, is over. The answer is not kept. The phrase is short, so that the
 * file's size, which the caller adds, is not cut from a message.
 */
export function answerNotShownAgainFailure(atMostTokens: number, shownTokens: number): Layer3CallError {
  return new Layer3CallError(
    `after the answer the provider showed it reads ${shownTokens} tokens, under the ${atMostTokens} the request can be `
    + 'with its answer, so the file may not have been read whole',
  );
}

/**
 * A sizing request failed or gave no count, so the provider has not shown
 * what size it reads and nothing more is sent. `cause` is a fixed phrase of
 * this module, or empty.
 */
export function sizingFailedFailure(cause: string): Layer3CallError {
  return new Layer3CallError(
    `the sizing request failed${cause === '' ? '' : ` (${cause})`} and nothing was sent after it, `
    + 'so the file may not have been read whole',
  );
}

/** The run has sent `atMost` sizing requests, this tool's own number, and sends no more. */
export function sizingUsedUpFailure(atMost: number): Layer3CallError {
  return new Layer3CallError(
    `the run's ${atMost} sizing requests were used before the provider showed that it reads a request of this size, `
    + 'so the file may not have been read whole',
  );
}

/** The answer stopped at a length limit, so it is not the whole answer. */
export function answerCutFailure(): Layer3CallError {
  return new Layer3CallError(
    "the provider's answer stopped at a length limit, so the file may not have been read whole",
  );
}

/**
 * A cause that says the file was not sent for its size, or may not have been
 * read whole, with the size of the file the request was for, in bytes as the
 * file was read. Any other cause is returned as it is.
 */
export function withFileSize(cause: string, content: string): string {
  return OVER_REQUEST_LIMIT.test(cause) || NOT_SHOWN.test(cause) || NOT_READ_WHOLE.test(cause)
    ? `${cause} (the file is ${Buffer.byteLength(content, 'utf8')} bytes)`
    : cause;
}

interface ErrorFacts {
  names: string[];
  codes: string[];
}

/** The names and codes of an error and of the errors it wraps, read to a fixed depth. */
function errorFacts(error: unknown): ErrorFacts {
  const facts: ErrorFacts = { names: [], codes: [] };
  const queue: unknown[] = [error];
  for (let seen = 0; queue.length > 0 && seen < 16; seen++) {
    const current = queue.shift();
    if (typeof current !== 'object' || current === null) continue;
    const { name, code, cause, errors } = current as {
      name?: unknown; code?: unknown; cause?: unknown; errors?: unknown;
    };
    if (typeof name === 'string') facts.names.push(name);
    if (typeof code === 'string') facts.codes.push(code);
    if (cause !== undefined) queue.push(cause);
    if (Array.isArray(errors)) queue.push(...errors.slice(0, 4));
  }
  return facts;
}

/**
 * The request or the reading of its answer threw.
 *
 * `stage` is where: `send` is the request itself, `receive` is reading the
 * answer's body. A timeout, an abort and a broken connection are looked for
 * first at both stages, because the body is read over the same connection: a
 * connection that ends while the body is read is a connection failure, and
 * only a body that arrived and could not be parsed is an unreadable answer.
 */
export function transportFailure(error: unknown, stage: 'send' | 'receive'): Layer3CallError {
  if (error instanceof Layer3CallError) return error;
  const { names, codes } = errorFacts(error);
  if (names.includes('TimeoutError') || codes.some((code) => TIMEOUT_CODES.has(code))) {
    return new Layer3CallError('the request to the provider timed out');
  }
  if (names.includes('AbortError')) {
    return new Layer3CallError('the request to the provider was aborted before its answer arrived');
  }
  const code = codes.find((c) => ERROR_CODE_SHAPE.test(c));
  if (code !== undefined) {
    return new Layer3CallError(`the connection to the provider failed (${code})`);
  }
  const message = error instanceof Error ? error.message : '';
  if (names[0] === 'TypeError' && (message === 'fetch failed' || message === 'terminated')) {
    return new Layer3CallError('the connection to the provider failed');
  }
  if (stage === 'receive') {
    if (names[0] === 'SyntaxError') return unreadableAnswerFailure();
    return new Layer3CallError("the provider's answer could not be received");
  }
  return new Layer3CallError('the request to the provider could not be sent');
}

/**
 * The cause to record for a file whose analysis threw.
 *
 * A failed call to the provider is one of the fixed phrases above. Anything
 * else failed on this machine, and its text is kept in bounded form.
 */
export function describeAnalysisFailure(error: unknown): string {
  if (error instanceof Layer3CallError) return error.message;
  const text = boundCauseText(error instanceof Error ? error.message : String(error));
  return text === '' ? 'the analysis call failed' : `the analysis call failed: ${text}`;
}
