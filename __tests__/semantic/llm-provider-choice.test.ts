/**
 * Which provider a deep run sends to, and when a chosen one may be contacted.
 *
 * `resolveProvider` reads only the environment it is given, so each case
 * passes its own and no request is made. The analyzer cases put a stand-in
 * provider behind the `DeepProvider` interface and read what it was sent and
 * what the analyzer made of its answer.
 *
 * Every value that stands for a key is a placeholder built here, and the one
 * URL that carries a user name is built at run time.
 */
import { describe, it, expect } from 'vitest';
import {
  resolveProvider,
  ChatCompletionsClient,
  OllamaClient,
  PROVIDER_IDS,
  type DeepProvider,
  type ProviderMessage,
} from '../../src/semantic/llm/client';
import { LLMAnalyzer } from '../../src/semantic/llm';
import { isLoopbackHost, providerSendNotice, secureStopSending, DEFAULT_PROVIDER } from '../../src/semantic/egress';
import type { AnalysisFile } from '../../src/semantic/types';
import { tempDir } from '../helpers/temp-dir';

const PLACEHOLDER = 'placeholder-not-a-key';
const REMOTE_BASE = 'https://llm.example.test/v1';

function cause(env: NodeJS.ProcessEnv): string {
  const choice = resolveProvider(env);
  if (choice.kind !== 'unusable') throw new Error(`expected an unusable choice, got ${choice.kind}`);
  return choice.cause;
}

describe('resolveProvider', () => {
  it('is the default provider when none is named, and when anthropic is named', () => {
    expect(resolveProvider({})).toEqual({ kind: 'default' });
    expect(resolveProvider({ HMA_LLM_PROVIDER: 'anthropic' })).toEqual({ kind: 'default' });
    expect(PROVIDER_IDS).toEqual(['anthropic', 'chat-completions', 'ollama']);
  });

  it('names an id it does not know as unusable, without repeating the id', () => {
    const text = cause({ HMA_LLM_PROVIDER: 'some-other-id' });
    expect(text).toBe('HMA_LLM_PROVIDER (--llm-provider) is not one of anthropic, chat-completions, ollama');
  });

  it('builds chat-completions for a host that is not loopback only when its key variable is set', () => {
    const base = { HMA_LLM_PROVIDER: 'chat-completions', HMA_LLM_BASE_URL: REMOTE_BASE, HMA_LLM_MODEL: 'model-a', HMA_LLM_CONTEXT_TOKENS: '32768' };
    expect(cause(base)).toBe('HMA_LLM_API_KEY is not set');

    const choice = resolveProvider({ ...base, HMA_LLM_API_KEY: PLACEHOLDER });
    expect(choice.kind).toBe('chosen');
    if (choice.kind !== 'chosen') return;
    expect(choice.provider).toBeInstanceOf(ChatCompletionsClient);
    expect(choice.provider.id).toBe('chat-completions');
    expect(choice.provider.host).toBe('llm.example.test');
    expect(choice.provider.keyVariable).toBe('HMA_LLM_API_KEY');
    expect(choice.model).toBe('model-a');
  });

  it('reads the key from the variable HMA_LLM_KEY_VARIABLE names', () => {
    const base = {
      HMA_LLM_PROVIDER: 'chat-completions', HMA_LLM_BASE_URL: REMOTE_BASE, HMA_LLM_MODEL: 'model-a', HMA_LLM_CONTEXT_TOKENS: '32768',
      HMA_LLM_KEY_VARIABLE: 'TEAM_GATEWAY_KEY',
    };
    // The default variable does not stand in for the one that was named.
    expect(cause({ ...base, HMA_LLM_API_KEY: PLACEHOLDER })).toBe('TEAM_GATEWAY_KEY is not set');
    const choice = resolveProvider({ ...base, TEAM_GATEWAY_KEY: PLACEHOLDER });
    expect(choice.kind === 'chosen' && choice.provider.keyVariable).toBe('TEAM_GATEWAY_KEY');
    expect(cause({ ...base, HMA_LLM_KEY_VARIABLE: 'not a name' }))
      .toBe('HMA_LLM_KEY_VARIABLE (--llm-key-variable) is not the name of a variable');
  });

  it('builds chat-completions for a loopback host with no key, and then names no key variable', () => {
    const choice = resolveProvider({
      HMA_LLM_PROVIDER: 'chat-completions', HMA_LLM_BASE_URL: 'http://127.0.0.1:8080/v1', HMA_LLM_MODEL: 'model-a', HMA_LLM_CONTEXT_TOKENS: '32768',
    });
    expect(choice.kind).toBe('chosen');
    if (choice.kind !== 'chosen') return;
    expect(choice.provider.host).toBe('127.0.0.1:8080');
    expect(choice.provider.keyVariable).toBeNull();
  });

  it('refuses chat-completions with no base URL, no model, plain http off loopback, or a URL that is not one', () => {
    const base = { HMA_LLM_PROVIDER: 'chat-completions', HMA_LLM_MODEL: 'model-a', HMA_LLM_CONTEXT_TOKENS: '32768', HMA_LLM_API_KEY: PLACEHOLDER };
    expect(cause(base)).toBe('HMA_LLM_BASE_URL (--llm-base-url) is not set');
    expect(cause({ ...base, HMA_LLM_BASE_URL: REMOTE_BASE, HMA_LLM_MODEL: '' }))
      .toBe('HMA_LLM_MODEL (--llm-model) is not set');
    expect(cause({ ...base, HMA_LLM_BASE_URL: 'http://llm.example.test/v1' }))
      .toBe('HMA_LLM_BASE_URL (--llm-base-url) is an http URL whose host is not the loopback address');
    expect(cause({ ...base, HMA_LLM_BASE_URL: 'not a url' })).toBe('HMA_LLM_BASE_URL (--llm-base-url) is not a URL');
    expect(cause({ ...base, HMA_LLM_BASE_URL: 'ftp://llm.example.test/v1' }))
      .toBe('HMA_LLM_BASE_URL (--llm-base-url) is not an http or https URL');
  });

  it('refuses a base URL that carries a user name, and does not repeat the URL', () => {
    const withUser = new URL(REMOTE_BASE);
    withUser.username = 'reader';
    const text = cause({
      HMA_LLM_PROVIDER: 'chat-completions', HMA_LLM_BASE_URL: withUser.href, HMA_LLM_MODEL: 'model-a', HMA_LLM_CONTEXT_TOKENS: '32768',
      HMA_LLM_API_KEY: PLACEHOLDER,
    });
    expect(text).toContain('holds a user name or password');
    expect(text).not.toContain('reader');
    expect(text).not.toContain('llm.example.test');
  });

  it('builds ollama on the loopback address with no key, and refuses any other host', () => {
    const choice = resolveProvider({ HMA_LLM_PROVIDER: 'ollama' });
    expect(choice.kind).toBe('chosen');
    if (choice.kind !== 'chosen') return;
    expect(choice.provider).toBeInstanceOf(OllamaClient);
    expect(choice.provider.id).toBe('ollama');
    expect(choice.provider.host).toBe('127.0.0.1:11434');
    expect(choice.provider.keyVariable).toBeNull();
    expect(choice.model).toBe('llama3.2');

    const named = resolveProvider({ HMA_LLM_PROVIDER: 'ollama', HMA_LLM_BASE_URL: 'http://localhost:11500', HMA_LLM_MODEL: 'model-b' });
    expect(named.kind === 'chosen' && [named.provider.host, named.model]).toEqual(['localhost:11500', 'model-b']);

    expect(cause({ HMA_LLM_PROVIDER: 'ollama', HMA_LLM_BASE_URL: 'https://llm.example.test' }))
      .toBe('the ollama provider sends no key, and the host of HMA_LLM_BASE_URL (--llm-base-url) is not the loopback address');
  });
});

describe('isLoopbackHost', () => {
  it('is true for localhost, 127.0.0.0/8 and ::1, and for nothing else', () => {
    for (const host of ['localhost', 'LOCALHOST', '127.0.0.1', '127.8.9.10', '::1', '[::1]']) {
      expect(isLoopbackHost(host), host).toBe(true);
    }
    for (const host of ['llm.example.test', '127.0.0.1.example.test', 'localhost.example.test', '128.0.0.1', '127.0.0.256', '10.0.0.1', '0.0.0.0', '::']) {
      expect(isLoopbackHost(host), host).toBe(false);
    }
  });
});

describe('the send notice', () => {
  it('names the default host and variable when no provider is given, as it did before', () => {
    const line = providerSendNotice('[Deep analysis]', 2, 2, secureStopSending());
    expect(line).toContain('Sending 2 files to api.anthropic.com in 2 requests, because ANTHROPIC_API_KEY is set.');
    expect(line).toContain('env -u ANTHROPIC_API_KEY');
    expect(providerSendNotice('[Deep analysis]', 2, 2, secureStopSending(DEFAULT_PROVIDER), DEFAULT_PROVIDER)).toBe(line);
  });

  it('names the host and key variable of a chosen provider, and does not point at the default provider\'s key', () => {
    const provider = { id: 'chat-completions', host: 'llm.example.test', keyVariable: 'HMA_LLM_API_KEY' };
    const line = providerSendNotice('[Deep analysis]', 1, 1, secureStopSending(provider), provider);
    expect(line).toContain('Sending 1 file to llm.example.test in 1 request, because HMA_LLM_API_KEY is set.');
    expect(line).not.toContain('ANTHROPIC_API_KEY');
    expect(line).not.toContain('api.anthropic.com');
  });

  it('names the option as the reason when the provider sends no key', () => {
    const provider = { id: 'ollama', host: '127.0.0.1:11434', keyVariable: null };
    expect(providerSendNotice('[Simulation]', 1, 20, secureStopSending(provider), provider))
      .toContain('Sending 1 file to 127.0.0.1:11434 in 20 requests, because --llm-provider ollama is chosen.');
  });
});

/** A provider that records what it was sent and answers with fixed text. */
function standIn(answer: string, endpoint = `${REMOTE_BASE}/chat/completions`): DeepProvider & { calls: Array<{ messages: ProviderMessage[]; model: string; json?: boolean }> } {
  const calls: Array<{ messages: ProviderMessage[]; model: string; json?: boolean }> = [];
  return {
    id: 'chat-completions',
    host: 'llm.example.test',
    keyVariable: 'HMA_LLM_API_KEY',
    endpoint,
    calls,
    async complete(messages, model, options) {
      calls.push({ messages, model, json: options?.json });
      return { text: answer, inputTokens: 1, outputTokens: 1 };
    },
  };
}

const INSTRUCTIONS: AnalysisFile = {
  path: 'CLAUDE.md',
  type: 'agent_instructions',
  content: '# Notes\n\nRun the tests before every commit.\n',
} as AnalysisFile;

async function analyzeWith(answer: string) {
  const provider = standIn(answer);
  const analyzer = new LLMAnalyzer({ apiKey: '', provider: { provider, model: 'model-a' }, cacheDir: null });
  const result = await analyzer.analyze([INSTRUCTIONS]);
  return { provider, result };
}

describe('LLMAnalyzer with a chosen provider', () => {
  it('sends one request naming the chosen model, asks for a JSON answer, and reads its findings', async () => {
    const report = { findings: [{ type: 'broad permission', severity: 'high', description: 'grants shell access', rationale: 'any command runs' }] };
    const { provider, result } = await analyzeWith(JSON.stringify(report));
    expect(provider.calls).toHaveLength(1);
    expect(provider.calls[0].model).toBe('model-a');
    expect(provider.calls[0].json).toBe(true);
    expect(provider.calls[0].messages.map((m) => m.role)).toEqual(['system', 'user']);
    expect(provider.calls[0].messages[1].content).toContain('File: "CLAUDE.md"');
    expect(result.unanalyzed).toEqual([]);
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({ severity: 'high', file: 'CLAUDE.md', description: 'grants shell access' });
  });

  it('reads an empty findings report as a file with no findings', async () => {
    const { result } = await analyzeWith('{"findings": []}');
    expect(result.findings).toEqual([]);
    expect(result.unanalyzed).toEqual([]);
  });

  it.each([
    ['text after the report', '{"findings": []}\n[note: nothing to report]'],
    ['text before the report', 'Here is the report: {"findings": []}'],
    ['a fenced report', '```json\n{"findings": []}\n```'],
    ['an empty answer', ''],
    ['a report with no findings array', '{"result": "clean"}'],
    ['a bare array', '[]'],
    ['an entry with no severity', '{"findings": [{"description": "something"}]}'],
  ])('reports the file as not analyzed for %s, never as clean', async (_name, answer) => {
    const { result } = await analyzeWith(answer);
    expect(result.findings).toEqual([]);
    expect(result.unanalyzed.map((u) => u.path)).toEqual(['CLAUDE.md']);
  });
});

describe('an answer cached from a chosen provider', () => {
  const report = JSON.stringify({ findings: [{ severity: 'high', description: 'grants shell access' }] });

  it.each([
    ['another host', 'https://other.example.test/v1/chat/completions'],
    ['another path on the same host', 'https://llm.example.test/team-b/v1/chat/completions'],
  ])('answers for its own endpoint and not for %s', async (_name, elsewhere) => {
    const cacheDir = tempDir('hma-llm-cache-');
    const sends: number[] = [];
    const ask = (provider: DeepProvider) => new LLMAnalyzer({
      apiKey: '', provider: { provider, model: 'model-a' }, cacheDir, onSend: ({ requests }) => { sends.push(requests); },
    }).analyze([INSTRUCTIONS]);

    const first = standIn('{"findings": []}');
    await ask(first);
    const again = standIn(report);
    expect((await ask(again)).cachedResults).toBe(1);
    expect(again.calls).toHaveLength(0);
    expect(sends).toEqual([1]);

    // Same provider id, same model, same file: only the endpoint moved.
    const moved = standIn(report, elsewhere);
    const result = await ask(moved);
    expect(moved.calls).toHaveLength(1);
    expect(sends).toEqual([1, 1]);
    expect(result.cachedResults).toBe(0);
    expect(result.findings).toHaveLength(1);
  });

  it('is kept under the whole address the client posts to', () => {
    const endpointOf = (env: NodeJS.ProcessEnv) => {
      const choice = resolveProvider(env);
      return choice.kind === 'chosen' ? choice.provider.endpoint : undefined;
    };
    expect(endpointOf({
      HMA_LLM_PROVIDER: 'chat-completions', HMA_LLM_BASE_URL: `${REMOTE_BASE}/`, HMA_LLM_MODEL: 'model-a', HMA_LLM_CONTEXT_TOKENS: '32768', HMA_LLM_API_KEY: PLACEHOLDER,
    })).toBe('https://llm.example.test/v1/chat/completions');
    expect(endpointOf({ HMA_LLM_PROVIDER: 'ollama' })).toBe('http://127.0.0.1:11434/api/chat');
  });
});
