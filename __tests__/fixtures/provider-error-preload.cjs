/**
 * Answers every Layer 3 HTTP call with an error status, so a test can check
 * what a failed call is reported as.
 *
 *   HMA_STUB_PROVIDER_STATUS  the HTTP status (a number)
 *   HMA_STUB_PROVIDER_BODY    the error body text, returned as the provider's
 *                             `error.message`
 *
 * Patching `globalThis.fetch` means the run makes no network call and needs no
 * API key.
 */
const status = Number(process.env.HMA_STUB_PROVIDER_STATUS || '500');
const message = process.env.HMA_STUB_PROVIDER_BODY || '';

globalThis.fetch = async () => ({
  ok: false,
  status,
  text: async () => JSON.stringify({ type: 'error', error: { type: 'stub_error', message } }),
  json: async () => ({}),
});
