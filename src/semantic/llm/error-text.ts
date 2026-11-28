/**
 * What a failed Layer 3 call is reported as.
 *
 * The raw text of an error used to reach the progress line and the
 * `SEM-LLM-NOT-ANALYZED` message verbatim: the provider's whole error body,
 * with its newlines and any terminal escape sequences, and whatever a local
 * failure put in its message. A newline split the progress line and the
 * finding, an escape sequence reached the terminal, and a provider body can
 * echo part of the request.
 *
 * So an error the client raises is mapped to a FIXED phrase: an HTTP status
 * names what the status means and the provider's body is dropped, a network
 * failure names its errno code, a timeout and an unreadable reply have their
 * own phrases. Anything else is reported as a short excerpt: control
 * characters removed, credential values redacted by the same redaction the
 * request itself goes through, and truncated.
 */
import { redactForEgress } from '../egress';

/** The longest excerpt of an unrecognised error that is reported. */
export const ERROR_EXCERPT_MAX_CHARS = 160;

/** An errno-like code: `ENOTFOUND`, `UND_ERR_CONNECT_TIMEOUT`. Nothing else is echoed. */
const ERRNO_CODE = /^[A-Z][A-Z0-9_]{1,47}$/;

/** `Anthropic API error (429): …`, the form `AnthropicClient.send` throws. */
const PROVIDER_STATUS = /^Anthropic API error \((\d{3})\)/;

function statusPhrase(status: number): string {
  const http = `HTTP ${status}`;
  switch (status) {
    case 400: return `the provider rejected the request (${http})`;
    case 401: return `the provider did not accept the API key (${http})`;
    case 403: return `the API key is not permitted to make this request (${http})`;
    case 404: return `the provider did not find the model or endpoint (${http})`;
    case 408: return `the provider timed out waiting for the request (${http})`;
    case 413: return `the request was larger than the provider accepts (${http})`;
    case 429: return `the provider rate-limited the request (${http})`;
    case 529: return `the provider was overloaded (${http})`;
    default:
      if (status >= 500) return `the provider had a server error (${http})`;
      return `the provider returned an error status (${http})`;
  }
}

function errnoCode(value: unknown): string | undefined {
  if (typeof value !== 'object' || value === null) return undefined;
  const code = (value as { code?: unknown }).code;
  return typeof code === 'string' && ERRNO_CODE.test(code) ? code : undefined;
}

/**
 * The excerpt of an unrecognised error: one line, no control characters, no
 * credential value, at most `ERROR_EXCERPT_MAX_CHARS` characters.
 */
export function sanitizeErrorExcerpt(text: string): string {
  // C0, DEL and C1 controls, and the line and paragraph separators, become a
  // space; an ESC is removed with the escape sequence it starts.
  const flat = text
    .replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, ' ')
    .replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  const redacted = redactForEgress(flat).text;
  const chars = Array.from(redacted);
  const excerpt = chars.length > ERROR_EXCERPT_MAX_CHARS
    ? `${chars.slice(0, ERROR_EXCERPT_MAX_CHARS - 1).join('').trimEnd()}…`
    : redacted;
  return excerpt === '' ? 'an error with no message' : excerpt;
}

/** The phrase a failed Layer 3 call is reported under. Never the raw error text. */
export function describeLayer3Error(err: unknown): string {
  const name = err instanceof Error ? err.name : undefined;
  const message = err instanceof Error ? err.message : String(err);

  const status = PROVIDER_STATUS.exec(message);
  if (status) return statusPhrase(Number(status[1]));

  if (name === 'AbortError' || name === 'TimeoutError') {
    return 'the request to the provider timed out';
  }

  // `fetch` raises `TypeError: fetch failed` and puts the socket error on `cause`.
  if (err instanceof TypeError && message === 'fetch failed') {
    const code = errnoCode((err as { cause?: unknown }).cause);
    return code ? `the provider could not be reached (${code})` : 'the provider could not be reached';
  }

  // The provider answered 2xx with a body that is not JSON.
  if (err instanceof SyntaxError) return 'the provider\'s reply was not valid JSON';

  // A local failure (a cache or budget file) carries an errno code: the code
  // is reported, the message, which names paths, is not.
  const code = errnoCode(err);
  if (code) return `a local operation failed (${code})`;

  return sanitizeErrorExcerpt(message);
}
