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
