'use strict';
// Answers the analysis provider on this machine and records what each request
// would have carried, preloaded with
//
//   NODE_OPTIONS='--require "__tests__/helpers/provider-capture.cjs"' node dist/cli.js secure <dir> --deep
//
// It fails closed in two layers:
//
// - `loopback-only.cjs` refuses every TCP connection to a host that is not
//   loopback, before the name is looked up. A request path this file does not
//   patch still cannot leave the machine; it fails as a refused connection.
// - `globalThis.fetch` is replaced. A request to `*.anthropic.com` is answered
//   here: a `report_findings` call with no findings when the request offers
//   that tool, the text `NO` otherwise. With $HMA_TEST_CAPTURE_HOST set to a
//   `host` or `host:port`, a request to exactly that authority is answered here
//   too, by its path: one ending in `/chat/completions` in the chat-completions
//   shape, `/api/chat` in the Ollama shape. A request that asked for a JSON
//   answer gets an empty findings report, any other the text `NO`. Every other
//   fetch, loopback included, fails as a refused connection does, so a NanoMind
//   daemon or Ollama running on the machine that runs the suite cannot take the
//   requests instead and change what is counted.
//
// Each provider request is appended to $HMA_TEST_PROVIDER_LOG as one JSON line
// holding the request body, the host, the authority (host and port), the path
// and the shape answered. The API key header is never recorded, only whether
// one was sent. The preload refuses to load without a log path, because a
// capture nobody can read proves nothing.
//
// One more request to the capture host is answered and not recorded: a `GET
// /api/ps` with no body and no query, Ollama's list of loaded models, which
// carries nothing of the scan. It lists the model the last `/api/chat` request
// named, with a `context_length` of $HMA_TEST_CAPTURE_CONTEXT_TOKENS, or of
// the `num_ctx` that request asked for when the variable is not set. A request
// to that path with a body, a query or another method is refused like any
// other. Every chat answer reports a prompt token count of one token for
// every four bytes of message text the request holds, rounded up, which is a
// count a whole read gives. $HMA_TEST_CAPTURE_PROMPT_TOKENS, when set, takes
// its place: a number is the count every chat answer reports, and `none`
// leaves the count out of every chat answer. With
// $HMA_TEST_CAPTURE_READ_TOKENS set to a number, the endpoint reads at most
// that many tokens of a request and cuts what is over: no count it reports is
// larger. $HMA_TEST_CAPTURE_SHRINK_AFTER, a number of chat requests, and
// $HMA_TEST_CAPTURE_SHRINK_TO, a number of tokens, load the model again with
// that smaller window once that many requests were answered.
//
// Each line also lists the send notices (`[Label] Sending N files to ...`) the
// process had written to stderr before that request, so a test can show the
// notice came first rather than only that it appeared somewhere.

require('./loopback-only.cjs');

const fs = require('node:fs');

const LOG = process.env.HMA_TEST_PROVIDER_LOG;
if (!LOG) {
  throw new Error('provider-capture.cjs: HMA_TEST_PROVIDER_LOG is not set, so nothing this run sends could be read back');
}

const PROVIDER = /(^|\.)anthropic\.com$/i;
const CAPTURE_HOST = (process.env.HMA_TEST_CAPTURE_HOST || '').toLowerCase();
const NOTICE = /^(\[[^\]]+\]) Sending \d+ files? to \S+ in \d+ requests?, because (?:\S+ is set|--llm-provider \S+ is chosen)\./gm;

const LOADED_CONTEXT = Number(process.env.HMA_TEST_CAPTURE_CONTEXT_TOKENS || 0);
const PROMPT_TOKENS_SET = process.env.HMA_TEST_CAPTURE_PROMPT_TOKENS || '';

/** The prompt token count a chat answer to `parsed` reports, or `undefined` when it reports none. */
function promptTokensFor(parsed) {
  if (PROMPT_TOKENS_SET === 'none') return undefined;
  const messages = parsed && Array.isArray(parsed.messages) ? parsed.messages : [];
  // The count that is set is given for a request that holds a file or a
  // probe. A sizing request, one message of digits and spaces, is counted as
  // read, so the endpoint shows a size and the request after it is sent.
  const sizing = messages.length === 1 && typeof (messages[0] && messages[0].content) === 'string'
    && /^[0-9 ]+$/.test(messages[0].content);
  if (PROMPT_TOKENS_SET !== '' && !sizing) return Number(PROMPT_TOKENS_SET);
  const bytes = messages.reduce(
    (sum, message) => sum + Buffer.byteLength(typeof (message && message.content) === 'string' ? message.content : '', 'utf8'),
    0,
  );
  const tokens = Math.ceil(bytes / 4);
  // An endpoint that cuts a request over what it reads to a length that
  // varies with the request: the next of `CUT_LENGTHS` for each one it cuts.
  if (CUT_LENGTHS.length > 0 && tokens > readsAtMost()) return CUT_LENGTHS[requestsCut++ % CUT_LENGTHS.length];
  return Math.max(1, Math.min(readsAtMost(), tokens));
}

const READ_TOKENS = Number(process.env.HMA_TEST_CAPTURE_READ_TOKENS || 0);
const SHRINK_AFTER = Number(process.env.HMA_TEST_CAPTURE_SHRINK_AFTER || 0);
const SHRINK_TO = Number(process.env.HMA_TEST_CAPTURE_SHRINK_TO || 0);
const CUT_LENGTHS = (process.env.HMA_TEST_CAPTURE_CUT_LENGTHS || '').split(',').map(Number).filter((n) => n > 0);
let requestsCut = 0;
let chatsAnswered = 0;

/** The most tokens of a request the endpoint reads now. */
function readsAtMost() {
  if (SHRINK_AFTER > 0 && chatsAnswered > SHRINK_AFTER) return SHRINK_TO;
  return READ_TOKENS > 0 ? READ_TOKENS : Infinity;
}
// The model and the context size the last `/api/chat` request named.
let lastOllama = null;

const noticesSeen = [];
const stderrWrite = process.stderr.write;
process.stderr.write = function noticeRecordingWrite(chunk, ...rest) {
  for (const m of String(chunk).matchAll(NOTICE)) noticesSeen.push(m[1]);
  return stderrWrite.call(this, chunk, ...rest);
};

function record(entry) {
  fs.appendFileSync(LOG, JSON.stringify(entry) + '\n');
}

async function bodyText(body) {
  if (body === undefined || body === null) return '';
  if (typeof body === 'string') return body;
  return Buffer.from(await new Response(body).arrayBuffer()).toString('utf8');
}

globalThis.fetch = async function capturedFetch(input, init = {}) {
  const href = typeof input === 'string' ? input : (input && input.url) || String(input);
  const url = new URL(href);
  // Which answer the request gets, or none.
  let shape = null;
  if (PROVIDER.test(url.hostname)) shape = 'messages';
  else if (CAPTURE_HOST !== '' && url.host.toLowerCase() === CAPTURE_HOST) {
    if (url.pathname.endsWith('/chat/completions')) shape = 'chat-completions';
    else if (url.pathname === '/api/chat') shape = 'ollama-chat';
  }
  if (
    shape === null && CAPTURE_HOST !== '' && url.host.toLowerCase() === CAPTURE_HOST
    && url.pathname === '/api/ps' && url.search === ''
    && String(init.method || 'GET').toUpperCase() === 'GET' && (init.body === undefined || init.body === null)
  ) {
    const models = lastOllama === null ? [] : [{
      name: lastOllama.model,
      model: lastOllama.model,
      context_length: LOADED_CONTEXT || lastOllama.asked,
    }];
    return new Response(JSON.stringify({ models }), { status: 200, headers: { 'content-type': 'application/json' } });
  }
  if (shape === null) {
    throw new TypeError('fetch failed', {
      cause: Object.assign(new Error(`connect ECONNREFUSED ${url.host} (only the provider is answered under this preload)`), {
        code: 'ECONNREFUSED',
      }),
    });
  }

  const body = await bodyText(init.body);
  let parsed = null;
  try { parsed = JSON.parse(body); } catch { /* recorded as text */ }
  const headers = new Headers(init.headers || {});
  const tools = parsed && Array.isArray(parsed.tools) ? parsed.tools : [];
  const jsonAsked = Boolean(parsed && (parsed.response_format || parsed.format));
  record({
    host: url.hostname,
    authority: url.host,
    path: url.pathname,
    shape,
    keySent: Boolean(headers.get('x-api-key') || headers.get('authorization')),
    tool: tools.length > 0 ? String(tools[0].name) : null,
    jsonAsked,
    body,
    noticesBefore: [...noticesSeen],
  });

  if (shape === 'ollama-chat') {
    lastOllama = {
      model: String((parsed && parsed.model) || 'capture'),
      asked: Number(parsed && parsed.options && parsed.options.num_ctx) || 0,
    };
  }
  if (shape !== 'messages') {
    const text = jsonAsked ? JSON.stringify({ findings: [] }) : 'NO';
    // `undefined` is left out by JSON.stringify, so the answer then carries no count.
    chatsAnswered++;
    const promptTokens = promptTokensFor(parsed);
    const answer = shape === 'chat-completions'
      ? {
        id: 'chatcmpl-capture',
        object: 'chat.completion',
        model: (parsed && parsed.model) || 'capture',
        choices: [{ index: 0, message: { role: 'assistant', content: text }, finish_reason: 'stop' }],
        usage: { prompt_tokens: promptTokens, completion_tokens: 1, total_tokens: promptTokens === undefined ? undefined : promptTokens + 1 },
      }
      : {
        model: (parsed && parsed.model) || 'capture',
        message: { role: 'assistant', content: text },
        done: true,
        prompt_eval_count: promptTokens,
        eval_count: 1,
      };
    return new Response(JSON.stringify(answer), { status: 200, headers: { 'content-type': 'application/json' } });
  }

  const content = tools.length > 0
    ? [{ type: 'tool_use', id: 'toolu_capture', name: tools[0].name, input: { findings: [] } }]
    : [{ type: 'text', text: 'NO' }];
  return new Response(JSON.stringify({
    id: 'msg_capture',
    type: 'message',
    role: 'assistant',
    model: (parsed && parsed.model) || 'capture',
    content,
    stop_reason: tools.length > 0 ? 'tool_use' : 'end_turn',
    stop_sequence: null,
    usage: { input_tokens: 1, output_tokens: 1 },
  }), { status: 200, headers: { 'content-type': 'application/json' } });
};
