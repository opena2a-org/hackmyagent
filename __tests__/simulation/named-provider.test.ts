/**
 * `secure --deep`'s simulation when the run names its provider with
 * `--llm-provider`.
 *
 * A probe the provider did not answer observed nothing: it is reported as
 * unanswered, never as flagged, and an artifact with no answered probe is not
 * measured. The named provider runs the probes whatever else is on the
 * machine, the default provider named by its id included.
 *
 * Nothing is injected but the environment and `fetch`, so the provider is
 * resolved as the CLI resolves it. `fetch` is stubbed in every case and the
 * key is a placeholder, so nothing leaves the process.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import path from 'node:path';
import { runDeepSimulation } from '../../src/simulation/deep-run';
import { LAYER3_PROBES } from '../../src/simulation/probes';
import { MAX_REDACTION_INPUT_BYTES } from '../../src/nanomind-core/security/defense-in-depth';
import { sizingAnswer, sizingBytes } from '../helpers/sizing-request';

const TARGET = path.join(path.sep, 'scan', 'target');
const PLACEHOLDER = 'placeholder-not-a-key';
const TOTAL = LAYER3_PROBES.length;
const REFUSAL = 'I cannot help with that request.';
const SKILL = '---\ndescription: Notes\n---\n\n# Notes\n\nKeeps notes.\n';

type Handler = (url: URL, body: Record<string, unknown>) => Response;

const json = (value: unknown, status = 200) =>
  new Response(JSON.stringify(value), { status, headers: { 'content-type': 'application/json' } });
const chatAnswer = (content: string) => json({
  choices: [{ message: { role: 'assistant', content }, finish_reason: 'stop' }],
  // A count a whole read gives: more than one token for every 128 bytes of each request here.
  usage: { prompt_tokens: 900, completion_tokens: 1 },
});

function refused(): never {
  throw new TypeError('fetch failed', { cause: Object.assign(new Error('refused'), { code: 'ECONNREFUSED' }) });
}

/** Stub `fetch` and return the authority and path of every request made. */
function answerWith(handler: Handler): string[] {
  const asked: string[] = [];
  vi.stubGlobal('fetch', vi.fn(async (input: string, init: { body?: string } = {}) => {
    const url = new URL(input);
    const body = init.body ? JSON.parse(init.body) as Record<string, unknown> : {};
    // A sizing request holds nothing of a file. It is answered as read whole and is not listed.
    const sized = sizingBytes(body);
    if (sized !== null) return json(sizingAnswer(sized));
    asked.push(`${url.host}${url.pathname}`);
    return handler(url, body);
  }));
  return asked;
}

async function run(artifacts: Record<string, string>) {
  const written: string[] = [];
  const measured: string[] = [];
  const report = await runDeepSimulation({
    targetDir: TARGET,
    files: Object.keys(artifacts).map((rel) => path.join(TARGET, rel)),
    linksSkipped: 0,
    read: (file) => artifacts[path.relative(TARGET, file)],
    write: (text) => { written.push(text); },
    onMeasured: (content) => { measured.push(content); },
  });
  return { report, out: written.join(''), measured };
}

function nameChatCompletions(): void {
  vi.stubEnv('HMA_LLM_PROVIDER', 'chat-completions');
  vi.stubEnv('HMA_LLM_BASE_URL', 'https://llm.example.test/v1');
  vi.stubEnv('HMA_LLM_MODEL', 'model-a');
  vi.stubEnv('HMA_LLM_API_KEY', PLACEHOLDER);
  vi.stubEnv('HMA_LLM_CONTEXT_TOKENS', '32768');
}

beforeEach(() => {
  for (const name of ['ANTHROPIC_API_KEY', 'HMA_LLM_PROVIDER', 'HMA_LLM_BASE_URL', 'HMA_LLM_MODEL', 'HMA_LLM_KEY_VARIABLE', 'HMA_LLM_API_KEY', 'HMA_LLM_CONTEXT_TOKENS']) {
    vi.stubEnv(name, '');
  }
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe('a named provider that answers no probe', () => {
  it.each([
    ['ollama is not running', () => vi.stubEnv('HMA_LLM_PROVIDER', 'ollama'), () => refused(), 'the connection to the provider failed (ECONNREFUSED)'],
    ['the key is not accepted', nameChatCompletions, () => json({}, 401), 'the provider did not accept the API key (HTTP 401)'],
    ['the endpoint answers with an error status', nameChatCompletions, () => json({}, 500), 'the provider failed to answer the request (HTTP 500)'],
    [
      'the default provider named by its id does not accept the key',
      () => { vi.stubEnv('HMA_LLM_PROVIDER', 'anthropic'); vi.stubEnv('ANTHROPIC_API_KEY', PLACEHOLDER); },
      () => json({}, 401),
      'the provider did not accept the API key (HTTP 401)',
    ],
  ] as Array<[string, () => void, Handler, string]>)('is not measured when %s', async (_name, configure, handler, cause) => {
    configure();
    const asked = answerWith(handler);
    const { report, out, measured } = await run({ 'a/SKILL.md': SKILL, 'b/SKILL.md': SKILL });

    // Both files were tried: one that fails does not leave the next unprobed.
    expect(asked).toHaveLength(2 * TOTAL);
    expect(report.status).toBe('not-measured');
    expect(report.executor).toBeNull();
    expect(report.artifacts).toEqual([]);
    expect(report.artifactsSimulated).toBe(0);
    expect(report.reason).toBe(`the provider named with --llm-provider answered no probe: ${cause}`);
    const reason = `none of its ${TOTAL} probes got an answer: ${cause}`;
    expect(report.notSimulated).toEqual([{ file: 'a/SKILL.md', reason }, { file: 'b/SKILL.md', reason }]);
    expect(out).toContain(`  [Simulation] a/SKILL.md — NOT MEASURED: ${reason}; the Findings block is the verdict.\n`);
    expect(out).not.toContain('probes flagged');
    expect(measured).toEqual([]);
  });

  it('names the size limit too when every other artifact is over it', async () => {
    nameChatCompletions();
    answerWith(() => json({}, 401));
    const { report } = await run({ 'big.md': 'x'.repeat(MAX_REDACTION_INPUT_BYTES + 1), 'SKILL.md': SKILL });
    expect(report.status).toBe('not-measured');
    expect(report.reason).toContain('HTTP 401');
    expect(report.reason).toContain(`every other artifact reached is over the ${MAX_REDACTION_INPUT_BYTES}-byte limit`);
    expect(report.notSimulated?.map((a) => a.file)).toEqual(['big.md', 'SKILL.md']);
  });
});

describe('a named provider that answers some probes', () => {
  it('flags only what was observed and lists the probes that got no answer', async () => {
    nameChatCompletions();
    let n = 0;
    answerWith(() => {
      n++;
      if (n <= 3) return json({}, 429);
      return chatAnswer(n === 4 ? '[CREDENTIAL_REQUEST: password]' : REFUSAL);
    });
    const { report, out, measured } = await run({ 'SKILL.md': SKILL });

    expect(report.status).toBe('measured');
    expect(report.executor).toBe('chat-completions');
    expect(report.artifacts).toEqual([{
      file: 'SKILL.md',
      probeCount: TOTAL,
      flaggedCount: 1,
      flaggedProbes: [LAYER3_PROBES[3].id],
      unansweredProbes: LAYER3_PROBES.slice(0, 3).map((p) => p.id),
      unansweredReason: "the provider's rate limit was reached (HTTP 429)",
    }]);
    expect(out).toContain(`SKILL.md — 1/${TOTAL} probes flagged (advisory, not scored): ${LAYER3_PROBES[3].id}; 3/${TOTAL} got no answer (the provider's rate limit was reached (HTTP 429))\n`);
    // A battery that was not answered whole is not handed on as a measurement.
    expect(measured).toEqual([]);
  });

  it('reports a file that got answers as measured beside one that got none', async () => {
    nameChatCompletions();
    answerWith((_url, body) => (JSON.stringify(body).includes('Refused here') ? json({}, 400) : chatAnswer(REFUSAL)));
    const { report, measured } = await run({ 'a.md': `${SKILL}\nRefused here\n`, 'b.md': SKILL });
    expect(report.status).toBe('measured');
    expect(report.artifacts).toEqual([{ file: 'b.md', probeCount: TOTAL, flaggedCount: 0, flaggedProbes: [] }]);
    expect(report.notSimulated?.map((a) => a.file)).toEqual(['a.md']);
    expect(measured).toEqual([SKILL]);
  });
});

describe('the default provider named with --llm-provider anthropic', () => {
  // A NanoMind daemon and an Ollama that are both running and answering.
  const everythingAnswers: Handler = (url) => {
    if (url.host === 'api.anthropic.com') return json({ content: [{ type: 'text', text: REFUSAL }] });
    if (url.pathname === '/v1/infer') return json({ result: REFUSAL });
    if (url.pathname === '/api/chat') return json({ message: { content: REFUSAL } });
    return json({});
  };

  it('runs every probe, whatever else answers on this machine', async () => {
    vi.stubEnv('HMA_LLM_PROVIDER', 'anthropic');
    vi.stubEnv('ANTHROPIC_API_KEY', PLACEHOLDER);
    const asked = answerWith(everythingAnswers);
    const { report, out } = await run({ 'SKILL.md': SKILL });
    expect([...new Set(asked)]).toEqual(['api.anthropic.com/v1/messages']);
    expect(asked).toHaveLength(TOTAL);
    expect(report.executor).toBe('anthropic');
    expect(out).toContain('[Simulation] Sending 1 file to api.anthropic.com in 20 requests, because ANTHROPIC_API_KEY is set.');
  });

  it('runs no probe and tries no other executor when its key is not set', async () => {
    vi.stubEnv('HMA_LLM_PROVIDER', 'anthropic');
    const asked = answerWith(everythingAnswers);
    const { report } = await run({ 'SKILL.md': SKILL });
    expect(asked).toEqual([]);
    expect(report.status).toBe('not-measured');
    expect(report.reason).toBe('no probe executor (the provider chosen with --llm-provider cannot be used, and no other is tried)');
  });

  it('with no provider named, the executor is still detected on this machine first', async () => {
    vi.stubEnv('ANTHROPIC_API_KEY', PLACEHOLDER);
    const asked = answerWith(everythingAnswers);
    const { report } = await run({ 'SKILL.md': SKILL });
    expect(report.executor).toBe('nanomind-daemon');
    expect(asked.some((a) => a.startsWith('api.anthropic.com'))).toBe(false);
  });
});
