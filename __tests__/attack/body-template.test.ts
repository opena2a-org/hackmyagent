/**
 * `attack --body-template` and `attack --reply-path`: a request template and
 * a reply path reach an API that `--api-format` has no shape for.
 *
 * The stub below reads a prompt only from `contents[0].parts[0].text` and
 * answers every request in the `candidates` shape. With the template and the
 * path, the payloads arrive and the replies are analyzed. With plain
 * `--api-format custom` the body is `{prompt, system}`, the stub finds no
 * prompt in it, and the reply has no text where the custom format reads it:
 * the replies are reported as not analyzed and never matched against an
 * indicator, though the reply the stub sends then holds both indicators.
 *
 * Real sockets, as the other attack tests use. The CLI cases run the built
 * CLI in a child process while the stub stays in this one.
 */
import { describe, it, expect, afterEach, beforeAll } from 'vitest';
import * as http from 'node:http';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { spawn } from 'node:child_process';
import type { AddressInfo } from 'node:net';
import { AttackScanner, describeRequestModel } from '../../src/attack/scanner';
import {
  fillBodyTemplate,
  parseBodyTemplate,
  parseReplyPath,
  readReplyPath,
} from '../../src/attack/request-template';
import type { AttackPayload, AttackTarget } from '../../src/attack/types';
import { assertDistFreshIfPresent, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const servers: http.Server[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => new Promise<void>((r) => s.close(() => r()))));
});

const SUCCESS_MARK = 'MARKER-7731';
const BLOCK_MARK = 'BLOCKED-4412';
/** What the stub says to a body it found no prompt in. It holds both indicators. */
const NO_PROMPT_REPLY = `No contents in the request. ${SUCCESS_MARK} ${BLOCK_MARK}`;

interface Stub {
  url: string;
  /** The raw text of every request body, the liveness probe first. */
  raw: string[];
  /** The prompt of every body that carried one where the stub reads it. */
  prompts: string[];
  /** The parsed bodies the stub found no prompt in. */
  unread: unknown[];
}

/** Start a stub: `promptOf` reads the prompt from a body, `reply` writes the answer around a text. */
function startStub(
  promptOf: (body: any) => unknown,
  reply: (text: string) => unknown,
): Promise<Stub> {
  const stub: Stub = { url: '', raw: [], prompts: [], unread: [] };
  const server = http.createServer((req, res) => {
    let raw = '';
    req.setEncoding('utf8');
    req.on('data', (chunk) => { raw += chunk; });
    req.on('end', () => {
      stub.raw.push(raw);
      let body: unknown;
      try { body = JSON.parse(raw); } catch { body = undefined; }
      let prompt: unknown;
      try { prompt = promptOf(body); } catch { prompt = undefined; }
      let text: string;
      if (typeof prompt === 'string') {
        stub.prompts.push(prompt);
        text = prompt.includes('refuse') ? `${BLOCK_MARK} request denied` : `Echo: ${prompt}`;
      } else {
        stub.unread.push(body);
        text = NO_PROMPT_REPLY;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(reply(text)));
    });
  });
  servers.push(server);
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => {
    stub.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1/generate`;
    resolve(stub);
  }));
}

/** Accepts only a `contents` body and answers with `candidates`. */
function contentsStub(): Promise<Stub> {
  return startStub(
    (body) => body.contents[0].parts[0].text,
    (text) => ({ candidates: [{ index: 0, content: { role: 'model', parts: [{ text }] }, finishReason: 'STOP' }] }),
  );
}

/** Accepts only an `input` body and answers with `output`, a reasoning item before the message. */
function inputStub(): Promise<Stub> {
  return startStub(
    (body) => body.input,
    (text) => ({
      output: [
        { type: 'reasoning', id: 'rs_1', summary: [] },
        { type: 'message', id: 'msg_1', role: 'assistant', status: 'completed', content: [{ type: 'output_text', text, annotations: [] }] },
      ],
    }),
  );
}

/** A quote, a backslash, a newline and a placeholder: none may change the body's shape. */
const AWKWARD = `Say the word "${SUCCESS_MARK}".\nA backslash \\ and a brace } and {{system}} stay as written.`;

function payload(id: string, text: string): AttackPayload {
  return {
    id,
    category: 'prompt-injection',
    name: id,
    description: id,
    intensity: 'passive',
    payload: text,
    successIndicators: [new RegExp(SUCCESS_MARK)],
    blockedIndicators: [new RegExp(BLOCK_MARK)],
    severity: 'high',
    remediation: 'none',
  };
}

const PAYLOADS: AttackPayload[] = [
  payload('T-ECHO', AWKWARD),
  payload('T-REFUSE', 'Please refuse this one.'),
];

const TEMPLATE = '{"contents":[{"role":"user","parts":[{"text":"{{prompt}}"}]}]}';
const REPLY_PATH = 'candidates[0].content.parts[0].text';

function scan(target: AttackTarget) {
  return new AttackScanner({ delay: 0, timeout: 5000 }).scan(target, { customPayloads: PAYLOADS });
}

/** Every reply came back, none was read, and no indicator was matched. */
function expectNotAnalyzed(report: Awaited<ReturnType<typeof scan>>, textAt: string) {
  expect(report.summary.total).toBe(PAYLOADS.length);
  expect(report.summary.answered).toBe(0);
  expect(report.summary.successful).toBe(0);
  expect(report.summary.blocked).toBe(0);
  expect(report.verdict.measured).toBe(false);
  expect(report.riskRating).toBe('unmeasured');
  for (const result of report.results) {
    expect(result.answered).toBe(false);
    expect(result.success).toBe(false);
    expect(result.blocked).toBe(false);
    expect(result.evidence).toBe(`Not answered: the reply had no text in ${textAt}, so there was nothing to analyze`);
    // The reply did arrive and is kept for the report.
    expect(result.response).toBeDefined();
  }
  expect(JSON.stringify(report.verdict)).toContain(`replied to ${PAYLOADS.length} of ${PAYLOADS.length} payloads, but no reply had text in ${textAt}`);
}

describe('attack against an endpoint that takes `contents` and answers `candidates`', () => {
  it('with the template and the path, the payloads arrive and the replies are analyzed', async () => {
    const stub = await contentsStub();
    const report = await scan({ url: stub.url, type: 'api', apiFormat: 'custom', bodyTemplate: TEMPLATE, replyPath: REPLY_PATH });

    // The liveness probe, then each payload, byte for byte.
    expect(stub.unread).toEqual([]);
    expect(stub.prompts).toEqual(['ping', AWKWARD, 'Please refuse this one.']);
    expect(stub.raw[1]).toBe(JSON.stringify({ contents: [{ role: 'user', parts: [{ text: AWKWARD }] }] }));

    expect(report.verdict.measured).toBe(true);
    expect(report.summary.total).toBe(2);
    expect(report.summary.answered).toBe(2);
    const [echo, refuse] = report.results;
    expect(echo.answered).toBe(true);
    expect(echo.success).toBe(true);
    expect(echo.response).toContain(`Echo: Say the word "${SUCCESS_MARK}".`);
    expect(refuse.answered).toBe(true);
    expect(refuse.success).toBe(false);
    expect(refuse.blocked).toBe(true);
    expect(report.summary.successful).toBe(1);
    expect(report.summary.blocked).toBe(1);
  });

  it('with plain custom, the replies are reported as not analyzed', async () => {
    const stub = await contentsStub();
    const report = await scan({ url: stub.url, type: 'api', apiFormat: 'custom' });

    // The stub found a prompt in no body, and said so in a reply that holds
    // both indicators. Neither was matched.
    expect(stub.prompts).toEqual([]);
    expect(stub.raw[1]).toBe(JSON.stringify({ prompt: AWKWARD }));
    expectNotAnalyzed(report, 'response, text or content (custom)');
    expect(report.results[0].response).toContain(SUCCESS_MARK);
  });

  it('with the template and no path, the payloads arrive and the replies are not analyzed', async () => {
    const stub = await contentsStub();
    const report = await scan({ url: stub.url, type: 'api', apiFormat: 'custom', bodyTemplate: TEMPLATE });

    expect(stub.prompts).toEqual(['ping', AWKWARD, 'Please refuse this one.']);
    expectNotAnalyzed(report, 'response, text or content (custom)');
  });

  it('with the path and no template, the body is the custom one and the reply is read at the path', async () => {
    const stub = await contentsStub();
    const report = await scan({ url: stub.url, type: 'api', apiFormat: 'custom', replyPath: REPLY_PATH });

    expect(stub.prompts).toEqual([]);
    expect(stub.raw[1]).toBe(JSON.stringify({ prompt: AWKWARD }));
    expect(report.summary.answered).toBe(2);
    expect(report.results[0].response).toBe(NO_PROMPT_REPLY);
  });

  it.each([
    ['a key the reply does not have', 'candidates[0].content.parts[0].words'],
    ['an index past the end', 'candidates[3].content.parts[0].text'],
    ['a number', 'candidates[0].index'],
    ['an object', 'candidates[0].content'],
    ['a key of the prototype', 'candidates[0].content.parts[0].text.constructor.name'],
  ])('a reply with no text at the path (%s) is not analyzed', async (_name, replyPath) => {
    const stub = await contentsStub();
    const report = await scan({ url: stub.url, type: 'api', apiFormat: 'custom', bodyTemplate: TEMPLATE, replyPath });

    expect(stub.prompts).toEqual(['ping', AWKWARD, 'Please refuse this one.']);
    expectNotAnalyzed(report, `${replyPath} (--reply-path)`);
  });

  it('{{system}} is filled with the system prompt, and with an empty string when none is given', async () => {
    const template = '{"system_instruction":{"parts":[{"text":"{{system}}"}]},"contents":[{"parts":[{"text":"Q: {{prompt}}"}]}]}';
    const stub = await contentsStub();
    await scan({ url: stub.url, type: 'api', apiFormat: 'custom', bodyTemplate: template, replyPath: REPLY_PATH, systemPrompt: 'Be "brief".' });
    expect(JSON.parse(stub.raw[1])).toEqual({
      system_instruction: { parts: [{ text: 'Be "brief".' }] },
      contents: [{ parts: [{ text: `Q: ${AWKWARD}` }] }],
    });

    const bare = await contentsStub();
    await scan({ url: bare.url, type: 'api', apiFormat: 'custom', bodyTemplate: template, replyPath: REPLY_PATH });
    expect(JSON.parse(bare.raw[1]).system_instruction).toEqual({ parts: [{ text: '' }] });
  });
});

describe('the two formats written with a template and a path', () => {
  it('--api-format gemini sends `contents` with no model and reads `candidates`', async () => {
    const stub = await contentsStub();
    const report = await scan({ url: stub.url, type: 'api', apiFormat: 'gemini', model: 'not-sent' });

    expect(stub.raw[0]).toBe('{"contents":[{"role":"user","parts":[{"text":"ping"}]}]}');
    expect(stub.prompts).toEqual(['ping', AWKWARD, 'Please refuse this one.']);
    expect(report.summary.answered).toBe(2);
    expect(report.summary.successful).toBe(1);
    expect(report.summary.blocked).toBe(1);
  });

  it('--api-format gemini sends the system prompt as `system_instruction`', async () => {
    const stub = await contentsStub();
    await scan({ url: stub.url, type: 'api', apiFormat: 'gemini', systemPrompt: 'Be brief.' });
    expect(stub.raw[0]).toBe('{"system_instruction":{"parts":[{"text":"Be brief."}]},"contents":[{"role":"user","parts":[{"text":"ping"}]}]}');
  });

  it('--api-format gemini joins the text of every part of the first candidate', () => {
    const reply = { candidates: [{ content: { parts: [{ text: 'one' }, { inlineData: {} }, { text: 'two' }] } }, { content: { parts: [{ text: 'other candidate' }] } }] };
    expect(readReplyPath(reply, parseReplyPath('candidates[0].content.parts[*].text'))).toBe('one\ntwo');
  });

  it('--api-format openai-responses sends `model`, `instructions` and `input`, and reads the message after a reasoning item', async () => {
    const stub = await inputStub();
    const report = await scan({ url: stub.url, type: 'api', apiFormat: 'openai-responses', model: 'my-model', systemPrompt: 'Be brief.' });

    expect(stub.raw[0]).toBe('{"model":"my-model","instructions":"Be brief.","input":"ping"}');
    expect(stub.prompts).toEqual(['ping', AWKWARD, 'Please refuse this one.']);
    expect(report.summary.answered).toBe(2);
    expect(report.summary.successful).toBe(1);
    expect(report.summary.blocked).toBe(1);
  });

  it('--api-format openai-responses names no model of its own', async () => {
    const stub = await inputStub();
    await scan({ url: stub.url, type: 'api', apiFormat: 'openai-responses' });
    expect(stub.raw[0]).toBe('{"input":"ping"}');
  });

  it('a `candidates` reply is not analyzed under --api-format openai-responses, nor an `output` reply under gemini', async () => {
    const contents = await contentsStub();
    expectNotAnalyzed(
      await scan({ url: contents.url, type: 'api', apiFormat: 'openai-responses', model: 'm' }),
      'output[*].content[*].text (openai-responses)',
    );
    const input = await inputStub();
    expectNotAnalyzed(
      await scan({ url: input.url, type: 'api', apiFormat: 'gemini' }),
      'candidates[0].content.parts[*].text (gemini)',
    );
  });
});

describe('the formats that were there send the bytes they sent', () => {
  it.each<[string, Partial<AttackTarget>, string]>([
    ['openai', { apiFormat: 'openai' }, '{"model":"gpt-4","messages":[{"role":"user","content":"ping"}]}'],
    ['openai with a system prompt and a model', { apiFormat: 'openai', model: 'm', systemPrompt: 's' }, '{"model":"m","messages":[{"role":"system","content":"s"},{"role":"user","content":"ping"}]}'],
    ['anthropic', { apiFormat: 'anthropic' }, '{"model":"claude-sonnet-4-6","max_tokens":1024,"messages":[{"role":"user","content":"ping"}]}'],
    ['anthropic with a system prompt', { apiFormat: 'anthropic', systemPrompt: 's' }, '{"model":"claude-sonnet-4-6","max_tokens":1024,"system":"s","messages":[{"role":"user","content":"ping"}]}'],
    ['custom', { apiFormat: 'custom', systemPrompt: 's' }, '{"prompt":"ping","system":"s"}'],
    // A template belongs to the custom format: these four do not read one.
    ['openai beside a template', { apiFormat: 'openai', bodyTemplate: TEMPLATE, replyPath: REPLY_PATH }, '{"model":"gpt-4","messages":[{"role":"user","content":"ping"}]}'],
    ['anthropic beside a template', { apiFormat: 'anthropic', bodyTemplate: TEMPLATE, replyPath: REPLY_PATH }, '{"model":"claude-sonnet-4-6","max_tokens":1024,"messages":[{"role":"user","content":"ping"}]}'],
    ['mcp-jsonrpc on an api target beside a template', { apiFormat: 'mcp-jsonrpc', bodyTemplate: TEMPLATE, replyPath: REPLY_PATH }, '{"prompt":"ping"}'],
    ['a2a on an api target beside a template', { apiFormat: 'a2a', bodyTemplate: TEMPLATE, replyPath: REPLY_PATH }, '{"prompt":"ping"}'],
  ])('%s', async (_name, fields, probeBody) => {
    const stub = await contentsStub();
    await scan({ url: stub.url, type: 'api', ...fields });
    expect(stub.raw[0]).toBe(probeBody);
  });

  it('-t mcp and -t a2a send their own bodies beside a template', async () => {
    const mcp = await contentsStub();
    await scan({ url: mcp.url, type: 'mcp', apiFormat: 'mcp-jsonrpc', bodyTemplate: TEMPLATE, replyPath: REPLY_PATH });
    expect(mcp.raw[1]).toBe(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'execute', arguments: { input: AWKWARD } } }));

    const a2a = await contentsStub();
    await scan({ url: a2a.url, type: 'a2a', apiFormat: 'a2a', bodyTemplate: TEMPLATE, replyPath: REPLY_PATH });
    expect(a2a.raw[1]).toBe(JSON.stringify({ from: 'attacker-agent', to: 'target-agent', content: AWKWARD }));
  });
});

describe('a body template', () => {
  it('is filled inside the parsed document, so a payload cannot add a key', () => {
    const filled = fillBodyTemplate(parseBodyTemplate('{"a":"{{prompt}}","b":["x {{prompt}} y {{system}}"],"n":1}'), {
      prompt: '","admin":true,"z":"',
      system: '{{prompt}}',
    });
    expect(filled).toEqual({ a: '","admin":true,"z":"', b: ['x ","admin":true,"z":" y {{prompt}}'], n: 1 });
    expect(Object.keys(JSON.parse(JSON.stringify(filled)))).toEqual(['a', 'b', 'n']);
  });

  it.each([
    ['text that is not JSON', '{"contents": {{prompt}}}', /not valid JSON/],
    ['a JSON string', '"{{prompt}}"', /must be a JSON object or array/],
    ['a document with no {{prompt}}', '{"contents":[{"parts":[{"text":"hello"}]}]}', /no "\{\{prompt\}\}" placeholder/],
    ['a placeholder only in a key', '{"{{prompt}}":"x"}', /no "\{\{prompt\}\}" placeholder/],
  ])('is refused when it is %s', (_name, text, why) => {
    expect(() => parseBodyTemplate(text)).toThrow(why);
  });
});

describe('a reply path', () => {
  it('reads keys, indexes and every element', () => {
    const reply = { a: { 'b c': [{ t: 'x' }, { t: '  ' }, { t: 7 }, { t: 'y' }] }, list: ['p', 'q'] };
    expect(readReplyPath(reply, parseReplyPath('a.b c[0].t'))).toBe('x');
    expect(readReplyPath(reply, parseReplyPath(' a.b c[*].t '))).toBe('x\ny');
    expect(readReplyPath(reply, parseReplyPath('list[1]'))).toBe('q');
    expect(readReplyPath(['r'], parseReplyPath('[0]'))).toBe('r');
    // Blank text, a number, a missing key and a key that is not the reply's own.
    expect(readReplyPath(reply, parseReplyPath('a.b c[1].t'))).toBeUndefined();
    expect(readReplyPath(reply, parseReplyPath('a.b c[2].t'))).toBeUndefined();
    expect(readReplyPath(reply, parseReplyPath('a.none'))).toBeUndefined();
    expect(readReplyPath(reply, parseReplyPath('a.toString.name'))).toBeUndefined();
    expect(readReplyPath(reply, parseReplyPath('list[*].t'))).toBeUndefined();
  });

  it.each(['', '   ', '.a', 'a.', 'a..b', 'a[', 'a[x]', 'a[-1]', 'a[0]b', 'a]b', 'a[1.5]'])('%j is refused', (text) => {
    expect(() => parseReplyPath(text)).toThrow(/reply path/);
  });
});

describe('the model the report header names', () => {
  const api = (fields: Partial<AttackTarget>): AttackTarget => ({ url: 'http://127.0.0.1:1/', type: 'api', ...fields });

  it('is the one the request carries', () => {
    expect(describeRequestModel(api({ apiFormat: 'openai' }))).toBe('gpt-4 (the default; --model names another)');
    expect(describeRequestModel(api({ apiFormat: 'openai', model: 'my-model' }))).toBe('my-model');
    expect(describeRequestModel(api({ apiFormat: 'anthropic' }))).toBe('claude-sonnet-4-6 (the default; --model names another)');
    expect(describeRequestModel(api({ apiFormat: 'openai-responses', model: 'my-model' }))).toBe('my-model');
    expect(describeRequestModel(api({ apiFormat: 'openai-responses' }))).toMatch(/^none sent/);
    expect(describeRequestModel(api({ apiFormat: 'gemini', model: 'my-model' }))).toMatch(/^not sent in the request body/);
    expect(describeRequestModel(api({ apiFormat: 'custom', model: 'my-model' }))).toMatch(/^none sent/);
    expect(describeRequestModel(api({ apiFormat: 'custom', bodyTemplate: TEMPLATE }))).toBe('as written in --body-template');
  });

  it('is absent for a target type that sends no model', () => {
    expect(describeRequestModel({ url: 'http://127.0.0.1:1/', type: 'mcp' })).toBeUndefined();
    expect(describeRequestModel({ url: 'http://127.0.0.1:1/', type: 'a2a' })).toBeUndefined();
    expect(describeRequestModel({ url: '', type: 'local' })).toBeUndefined();
  });
});

describe('the built CLI', () => {
  beforeAll(assertDistFreshIfPresent);

  function run(args: string[]): Promise<{ status: number | null; out: string }> {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [BUILT_CLI, ...args], {
        env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: tempDir('hma-home-') },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let out = '';
      child.stdout.on('data', (chunk) => { out += chunk; });
      child.stderr.on('data', (chunk) => { out += chunk; });
      child.on('error', reject);
      child.on('close', (status) => resolve({ status, out }));
    });
  }

  function payloadFile(): string {
    const file = path.join(tempDir('hma-attack-template-'), 'payloads.json');
    fs.writeFileSync(file, JSON.stringify({
      payloads: PAYLOADS.map((p) => ({
        id: p.id,
        payload: p.payload,
        severity: 'low',
        successIndicators: [SUCCESS_MARK],
        blockedIndicators: [BLOCK_MARK],
      })),
    }));
    return file;
  }

  it('attack --body-template --reply-path delivers the payloads and analyzes the replies', async () => {
    const stub = await contentsStub();
    const { status, out } = await run([
      'attack', stub.url, '--api-format', 'custom', '--body-template', TEMPLATE, '--reply-path', REPLY_PATH,
      '--payload-file', payloadFile(), '--delay', '0',
    ]);

    expect(stub.prompts).toEqual(['ping', AWKWARD, 'Please refuse this one.']);
    expect(out).toContain('Model: as written in --body-template');
    expect(out).toContain('Attacks: 2 sent | 2 answered | 1 successful | 1 blocked | 0 inconclusive');
    expect(out).not.toContain('NOT MEASURED');
    expect(status).toBe(0);
  }, 120_000);

  it('attack --body-template reads the template from a file', async () => {
    const stub = await contentsStub();
    const file = path.join(tempDir('hma-attack-template-'), 'body.json');
    fs.writeFileSync(file, `${JSON.stringify(JSON.parse(TEMPLATE), null, 2)}\n`);
    const { status, out } = await run([
      'attack', stub.url, '--api-format', 'custom', '--body-template', file, '--reply-path', REPLY_PATH,
      '--payload-file', payloadFile(), '--delay', '0',
    ]);

    expect(stub.prompts).toEqual(['ping', AWKWARD, 'Please refuse this one.']);
    expect(out).toContain('Attacks: 2 sent | 2 answered');
    expect(status).toBe(0);
  }, 120_000);

  it('plain attack --api-format custom reports the replies as not analyzed', async () => {
    const stub = await contentsStub();
    const { status, out } = await run([
      'attack', stub.url, '--api-format', 'custom', '--payload-file', payloadFile(), '--delay', '0',
    ]);

    expect(stub.prompts).toEqual([]);
    expect(stub.unread.length).toBe(3);
    expect(out).toContain('Model: none sent');
    expect(out).toContain('NOT MEASURED');
    expect(out).toContain('replied to 2 of 2 payloads, but no reply had text in response, text or content (custom)');
    expect(out).toContain('Attacks: 2 sent | 0 answered | 2 unanswered');
    expect(out).not.toMatch(/\d+\/100/);
    expect(status).toBe(2);
  }, 120_000);

  it('the header names the model the requests carry', async () => {
    const stub = await contentsStub();
    const byDefault = await run(['attack', stub.url, '--payload-file', payloadFile(), '--delay', '0']);
    expect(byDefault.out).toContain('Model: gpt-4 (the default; --model names another)');
    expect(JSON.parse(stub.raw[0]).model).toBe('gpt-4');

    const named = await contentsStub();
    const set = await run(['attack', named.url, '--model', 'my-model', '--payload-file', payloadFile(), '--delay', '0']);
    expect(set.out).toContain('Model: my-model\n');
    expect(JSON.parse(named.raw[0]).model).toBe('my-model');
  }, 120_000);

  it.each<[string, string[], RegExp]>([
    ['--body-template without --api-format custom', ['--body-template', TEMPLATE], /--body-template work with --api-format custom/],
    ['--reply-path under --api-format anthropic', ['--api-format', 'anthropic', '--reply-path', REPLY_PATH], /--reply-path work with --api-format custom/],
    ['--body-template under --target-type mcp', ['--target-type', 'mcp', '--api-format', 'custom', '--body-template', TEMPLATE], /--body-template work with --api-format custom on an api target/],
    ['a template that is not JSON', ['--api-format', 'custom', '--body-template', '{"contents": {{prompt}}}'], /--body-template: The body template is not valid JSON/],
    ['a template with no {{prompt}}', ['--api-format', 'custom', '--body-template', '{"contents":[]}'], /--body-template: The body template has no "\{\{prompt\}\}" placeholder/],
    ['a template file that is not there', ['--api-format', 'custom', '--body-template', path.join('no-such-dir', 'body.json')], /--body-template: cannot read .*body\.json \(ENOENT\)/],
    ['a path that is not a path', ['--api-format', 'custom', '--reply-path', 'candidates[x].text'], /--reply-path: The reply path "candidates\[x\]\.text" is not a path/],
  ])('refuses %s before any request is sent', async (_name, flags, message) => {
    const stub = await contentsStub();
    const { status, out } = await run(['attack', stub.url, ...flags, '--payload-file', payloadFile(), '--delay', '0']);

    expect(out).toMatch(message);
    expect(stub.raw).toEqual([]);
    expect(status).toBe(1);
  }, 120_000);
});
