/**
 * Makes every Layer 3 HTTP call fail in one chosen way, so a test of the
 * spawned CLI can read what the report says about each kind of failure.
 *
 * A preload for the reason `stub-analyst-preload.cjs` gives: the claim under
 * test is what the real CLI prints, and patching `globalThis.fetch` also
 * guarantees the suite makes no network call and needs no API key.
 *
 * HMA_STUB_PROVIDER_FAILURE names the failure:
 *   status:<n>    an error status whose body's message is HMA_STUB_PROVIDER_TEXT
 *   not-json      a 200 whose body is HMA_STUB_PROVIDER_TEXT, which is not JSON
 *   header        the request is refused as the HTTP client refuses a header
 *                 value it cannot send: the error quotes the value
 *   body-cut      a 200 whose body ends when the connection does
 *   body-timeout  a 200 whose body stops arriving
 */
const MODE = process.env.HMA_STUB_PROVIDER_FAILURE;
const TEXT = process.env.HMA_STUB_PROVIDER_TEXT ?? '';

function terminated(code) {
  const cause = new Error('other side closed');
  cause.code = code;
  return new TypeError('terminated', { cause });
}

if (typeof MODE === 'string' && MODE.startsWith('status:')) {
  const status = Number(MODE.slice('status:'.length));
  const body = JSON.stringify({ type: 'error', error: { type: 'authentication_error', message: TEXT } });
  globalThis.fetch = async () => ({ ok: false, status, json: async () => JSON.parse(body), text: async () => body });
} else if (MODE === 'not-json') {
  globalThis.fetch = async () => ({ ok: true, status: 200, json: async () => JSON.parse(TEXT), text: async () => TEXT });
} else if (MODE === 'header') {
  globalThis.fetch = async (_url, init) => {
    throw new TypeError(`Headers.append: "${init.headers['x-api-key']}" is an invalid header value.`);
  };
} else if (MODE === 'body-cut' || MODE === 'body-timeout') {
  const code = MODE === 'body-cut' ? 'UND_ERR_SOCKET' : 'UND_ERR_BODY_TIMEOUT';
  globalThis.fetch = async () => ({
    ok: true,
    status: 200,
    json: async () => { throw terminated(code); },
    text: async () => { throw terminated(code); },
  });
}
