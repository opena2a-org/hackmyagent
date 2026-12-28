/**
 * For a stand-in endpoint of the chat-completions provider: tell a sizing
 * request from a request that carries a file, and answer it as an endpoint
 * that read all of it does.
 */
/** The bytes of filler a request body holds when it is a sizing request, `null` when it is not one. */
export function sizingBytes(body: unknown): number | null {
  const messages = (body as { messages?: Array<{ content?: unknown } | null> } | null)?.messages;
  if (!Array.isArray(messages) || messages.length !== 1) return null;
  const content = messages[0]?.content;
  // The filler is digits and spaces (`sizingFiller` of `src/semantic/llm/client.ts`).
  if (typeof content !== 'string' || !/^[0-9 ]+$/.test(content)) return null;
  return content.length;
}

/** The answer of an endpoint that read a whole sizing request of `bytes` bytes: one token for every two bytes. */
export function sizingAnswer(bytes: number): unknown {
  return {
    choices: [{ index: 0, message: { role: 'assistant', content: 'OK' }, finish_reason: 'stop' }],
    usage: { prompt_tokens: Math.ceil(bytes / 2), completion_tokens: 1 },
  };
}
