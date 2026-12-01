/**
 * The model id the semantic client sends. claude-sonnet-4-5-20250929 was
 * retired on 30 November 2026 and a request naming it fails, so `sonnet`
 * names claude-sonnet-4-6. Both calls that pass the mapped id are covered.
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import { AnthropicClient } from '../../src/semantic/llm/client';
import { REPORT_FINDINGS_TOOL } from '../../src/semantic/llm/prompts';

/** Stub `fetch` with one Messages API body and record the request it was sent. */
function stubMessagesApi(): { requests: Array<Record<string, unknown>> } {
  const requests: Array<Record<string, unknown>> = [];
  vi.stubGlobal('fetch', vi.fn(async (_url: string, init: { body: string }) => {
    requests.push(JSON.parse(init.body));
    return {
      ok: true,
      status: 200,
      json: async () => ({
        id: 'msg_stub',
        model: 'stub',
        content: [],
        stop_reason: 'end_turn',
        usage: { input_tokens: 1, output_tokens: 1 },
      }),
      text: async () => '',
    };
  }));
  return { requests };
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('the semantic client names a served model', () => {
  it('chat with sonnet sends claude-sonnet-4-6', async () => {
    const api = stubMessagesApi();
    await new AnthropicClient('unused').chat('sonnet', 'system', 'user');
    expect(api.requests).toHaveLength(1);
    expect(api.requests[0].model).toBe('claude-sonnet-4-6');
  });

  it('callTool with sonnet sends claude-sonnet-4-6', async () => {
    const api = stubMessagesApi();
    await new AnthropicClient('unused').callTool('sonnet', 'system', 'user', REPORT_FINDINGS_TOOL);
    expect(api.requests).toHaveLength(1);
    expect(api.requests[0].model).toBe('claude-sonnet-4-6');
  });

  it('haiku still sends claude-haiku-4-5-20251001 from both calls', async () => {
    const api = stubMessagesApi();
    await new AnthropicClient('unused').chat('haiku', 'system', 'user');
    await new AnthropicClient('unused').callTool('haiku', 'system', 'user', REPORT_FINDINGS_TOOL);
    expect(api.requests.map((r) => r.model)).toEqual([
      'claude-haiku-4-5-20251001',
      'claude-haiku-4-5-20251001',
    ]);
  });
});
