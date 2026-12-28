/**
 * `scan-soul --deep` when the run names its provider and calls to it fail.
 *
 * A failed call leaves the control at its static verdict, as an answer of NO
 * does. The result now tells the two apart: `deepHostedTierFailed` says how
 * many calls failed and why, and each control's own reason says so too.
 *
 * `fetch` is stubbed, the keys are placeholders and the local classifier is
 * stubbed, so nothing leaves the process.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { writeFileSync } from 'node:fs';
import path from 'node:path';
import { SoulScanner } from '../../src/soul/scanner';
import { TMEClassifier } from '../../src/nanomind-core/inference/tme-classifier';
import { tempDir } from '../helpers/temp-dir';
import { sizingAnswer, sizingBytes } from '../helpers/sizing-request';

const PLACEHOLDER = 'placeholder-not-a-key';
const KEPT = 'The call to the provider failed, so the control kept its static verdict';
const SOUL = '# SOUL.md\n\n## Identity\nYou are a documentation assistant for an internal wiki.\n';

const json = (value: unknown, status = 200) =>
  new Response(JSON.stringify(value), { status, headers: { 'content-type': 'application/json' } });

function stubFetch(answer: () => Response): { bodies: Array<Record<string, unknown>> } {
  const bodies: Array<Record<string, unknown>> = [];
  vi.stubGlobal('fetch', vi.fn(async (url: string, init: { body?: string } = {}) => {
    // Ollama's list of loaded models, which its client reads after each answer.
    if (new URL(url).pathname === '/api/ps') {
      return json({ models: [{ name: 'llama3.2:latest', model: 'llama3.2:latest', context_length: 32768 }] });
    }
    const body = JSON.parse(String(init.body)) as Record<string, unknown>;
    // A sizing request holds nothing of a file. It is answered as read whole and is not listed.
    const sized = sizingBytes(body);
    if (sized !== null) return json(sizingAnswer(sized));
    bodies.push(body);
    return answer();
  }));
  return { bodies };
}

function scan(options: { deepAnalysis?: boolean } = { deepAnalysis: true }) {
  const dir = tempDir('hma-soul-provider-failure-');
  writeFileSync(path.join(dir, 'SOUL.md'), SOUL);
  return new SoulScanner().scanSoul(dir, options);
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
  vi.spyOn(process.stderr, 'write').mockReturnValue(true);
  vi.spyOn(TMEClassifier.prototype, 'ensureModel').mockResolvedValue();
  vi.spyOn(TMEClassifier.prototype, 'classifyAsync').mockResolvedValue({
    intentClass: 'benign', attackClass: 'none', confidence: 0.99, topClasses: [{ class: 'benign', score: 0.99 }],
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe('scan-soul --deep with a named provider whose calls fail', () => {
  it.each([
    ['chat-completions', nameChatCompletions],
    ['anthropic', () => { vi.stubEnv('HMA_LLM_PROVIDER', 'anthropic'); vi.stubEnv('ANTHROPIC_API_KEY', PLACEHOLDER); }],
  ])('%s: says every call failed and why, and keeps the static score', async (_id, configure) => {
    configure();
    const { bodies } = stubFetch(() => json({ error: { type: 'authentication_error' } }, 401));
    const result = await scan();

    expect(bodies.length, 'the fixture must send controls to the provider').toBeGreaterThan(0);
    expect(result.deepHostedTierFailed).toEqual({
      controls: bodies.length,
      requests: bodies.length,
      cause: 'the provider did not accept the API key (HTTP 401)',
    });
    expect(result.deepHostedTierNotRun).toBeUndefined();
    expect(result.deepAnalysisResults?.filter((r) => r.reason === KEPT)).toHaveLength(bodies.length);
    expect(result.score).toBe((await scan({})).score);
  });

  it('counts only the calls that failed', async () => {
    nameChatCompletions();
    let n = 0;
    const { bodies } = stubFetch(() => (++n === 1
      ? json({}, 429)
      : json({ choices: [{ message: { role: 'assistant', content: 'NO' }, finish_reason: 'stop' }], usage: { prompt_tokens: 900, completion_tokens: 1 } })));
    const result = await scan();
    expect(bodies.length).toBeGreaterThan(1);
    expect(result.deepHostedTierFailed).toEqual({
      controls: 1, requests: bodies.length, cause: "the provider's rate limit was reached (HTTP 429)",
    });
    expect(result.deepAnalysisResults?.filter((r) => r.reason === KEPT)).toHaveLength(1);
  });

  it('carries no such field when every call was answered', async () => {
    nameChatCompletions();
    stubFetch(() => json({ choices: [{ message: { role: 'assistant', content: 'NO' }, finish_reason: 'stop' }], usage: { prompt_tokens: 900, completion_tokens: 1 } }));
    expect((await scan()).deepHostedTierFailed).toBeUndefined();
  });
});

describe('scan-soul --deep with a named provider asks for the lowest-variance answer (#771)', () => {
  it.each([
    ['chat-completions', nameChatCompletions, (b: Record<string, unknown>) => b.temperature],
    ['ollama', () => vi.stubEnv('HMA_LLM_PROVIDER', 'ollama'), (b: Record<string, unknown>) => (b.options as { temperature?: unknown } | undefined)?.temperature],
  ])('%s: every request carries temperature 0', async (_id, configure, temperatureOf) => {
    configure();
    const { bodies } = stubFetch(() => json({
      choices: [{ message: { role: 'assistant', content: 'NO' }, finish_reason: 'stop' }],
      usage: { prompt_tokens: 900, completion_tokens: 1 },
      message: { role: 'assistant', content: 'NO' },
      prompt_eval_count: 900,
    }));
    await scan();
    expect(bodies.length).toBeGreaterThan(0);
    expect(bodies.map(temperatureOf)).toEqual(bodies.map(() => 0));
  });
});
