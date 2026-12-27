/**
 * The providers deep analysis can send to (Layer 3), and the choice among them.
 *
 * Three zero-dependency fetch() clients behind one interface, `DeepProvider`:
 * the Anthropic Messages API (the provider of a run that names none), a
 * chat-completions endpoint the person running the scan names, and Ollama on
 * this machine. Used only in CLI standalone mode (`--deep`). A run sends to
 * one of them, chosen by `--llm-provider` or `HMA_LLM_PROVIDER`, and by
 * nothing a scanned file holds.
 */

import {
  answerCutFailure,
  contextWindowUnknownFailure,
  httpStatusFailure,
  Layer3CallError,
  overLoadedWindowFailure,
  overRequestLimitFailure,
  promptCountMissingFailure,
  promptCountUnderFloorFailure,
  promptFilledWindowFailure,
  promptNotShownFailure,
  sizingFailedFailure,
  sizingUsedUpFailure,
  transportFailure,
  unreadableAnswerFailure,
} from './failure';
import { DEFAULT_PROVIDER, isLoopbackHost, PROVIDER_KEY_VARIABLE, type ProviderInfo } from '../egress';
import {
  OllamaBackend,
  OllamaStatusError,
  OLLAMA_DEFAULT_MODEL,
  OLLAMA_DEFAULT_URL,
} from '../../simulation/llm-executor';

/** One message of a request, in the order sent. */
export interface ProviderMessage {
  role: 'system' | 'user' | 'assistant';
  content: string;
}

export interface ProviderCallOptions {
  /** Ask for an answer that is one JSON value, where the provider has a setting for it. */
  json?: boolean;
  /** The most output tokens to ask for, where the provider takes a limit. */
  maxTokens?: number;
}

export interface ProviderReply {
  text: string;
  inputTokens: number;
  outputTokens: number;
}

/**
 * A provider deep analysis can send to.
 *
 * `host` is the one host its requests go to and `keyVariable` the environment
 * variable whose key they carry, `null` when they carry none. `endpoint` is the
 * whole address requests go to: two addresses on one host are two endpoints,
 * and an answer cached from one never stands for the other. `complete` takes
 * the messages and a model id and returns the answer's text. A failure leaves
 * it as a `Layer3CallError`, whose message is a fixed phrase.
 *
 * `requestByteLimit` is the most bytes of message text one request may hold
 * (`requestBytes`), where this tool knows the context window the provider
 * reads with: the one its request asks for (`ollama`) or the one the person
 * running the scan states (`chat-completions`). A request that holds more is
 * not sent. The default provider is the one without the member, and no
 * request to it is held back for its size.
 */
export interface DeepProvider extends ProviderInfo {
  readonly endpoint: string;
  readonly requestByteLimit?: number;
  complete(messages: ProviderMessage[], model: string, options?: ProviderCallOptions): Promise<ProviderReply>;
  /**
   * A provider that shows the size it reads with sizing requests has this
   * member. Called once after the last answer of a run, it shows the size
   * once more and returns what tells, for each answer `complete` returned,
   * whether it is still kept: `null`, or the cause it is not.
   */
  settle?(): Promise<(reply: ProviderReply) => Layer3CallError | null>;
}

/** The bytes of message text a request holds, as UTF-8, which is how it is sent. */
export function requestBytes(messages: ProviderMessage[]): number {
  return messages.reduce((bytes, message) => bytes + Buffer.byteLength(message.content, 'utf8'), 0);
}

/** The ids `--llm-provider` takes. */
export const PROVIDER_IDS = ['anthropic', 'chat-completions', 'ollama'] as const;
export type ProviderId = (typeof PROVIDER_IDS)[number];

export interface AnthropicMessage {
  role: 'user' | 'assistant';
  content: string;
}

/** A client tool the model is offered, as the Messages API declares one. */
export interface AnthropicTool {
  name: string;
  description: string;
  input_schema: Record<string, unknown>;
}

export interface AnthropicRequest {
  model: string;
  max_tokens: number;
  system?: string;
  messages: AnthropicMessage[];
  tools?: AnthropicTool[];
  tool_choice?: { type: 'tool'; name: string; disable_parallel_tool_use?: boolean };
}

export interface AnthropicResponse {
  id: string;
  content: Array<{ type: string; text?: string; name?: string; input?: unknown }>;
  model: string;
  stop_reason?: string | null;
  usage: {
    input_tokens: number;
    output_tokens: number;
  };
}

/**
 * What came back from a forced tool call, as the transport carried it.
 *
 * Nothing here is interpreted: no text is kept, and a missing stop reason is
 * `null` rather than a guess. Deciding what the answer means belongs to the
 * caller, which must treat "no call" as a non-answer, never as an empty one.
 */
export interface AnthropicToolResponse {
  stopReason: string | null;
  toolCalls: Array<{ name: string; input: unknown }>;
  inputTokens: number;
  outputTokens: number;
}

export interface AnthropicError {
  type: string;
  error: {
    type: string;
    message: string;
  };
}

/** Model ID mapping */
const MODEL_IDS = {
  haiku: 'claude-haiku-4-5-20251001',
  sonnet: 'claude-sonnet-4-6',
} as const;

export class AnthropicClient implements DeepProvider {
  readonly id = DEFAULT_PROVIDER.id;
  readonly host = DEFAULT_PROVIDER.host;
  readonly keyVariable = DEFAULT_PROVIDER.keyVariable;
  readonly endpoint: string;
  private apiKey: string;
  private baseUrl: string;

  constructor(apiKey: string, baseUrl: string = 'https://api.anthropic.com') {
    this.apiKey = apiKey;
    this.baseUrl = baseUrl;
    this.endpoint = `${baseUrl}/v1/messages`;
  }

  /**
   * Send messages to a model and return the text of the answer. A `system`
   * message travels in the request's `system` field, as this API takes it.
   */
  async complete(
    messages: ProviderMessage[],
    model: string,
    options: ProviderCallOptions = {},
  ): Promise<ProviderReply> {
    const system = messages.filter((m) => m.role === 'system').map((m) => m.content).join('\n\n');
    const body = await this.send({
      model,
      max_tokens: options.maxTokens ?? 4096,
      ...(system ? { system } : {}),
      messages: messages
        .filter((m): m is ProviderMessage & { role: 'user' | 'assistant' } => m.role !== 'system')
        .map((m) => ({ role: m.role, content: m.content })),
    });
    return {
      text: body.content.filter((c) => c.type === 'text').map((c) => c.text ?? '').join(''),
      inputTokens: body.usage.input_tokens,
      outputTokens: body.usage.output_tokens,
    };
  }

  /**
   * Send a message to Claude and get a text response.
   */
  async chat(
    model: 'haiku' | 'sonnet',
    systemPrompt: string,
    userMessage: string,
    maxTokens: number = 4096
  ): Promise<{ text: string; inputTokens: number; outputTokens: number }> {
    const body = await this.send({
      model: MODEL_IDS[model],
      max_tokens: maxTokens,
      system: systemPrompt,
      messages: [{ role: 'user', content: userMessage }],
    });
    const text = body.content
      .filter((c) => c.type === 'text')
      .map((c) => c.text ?? '')
      .join('');

    return {
      text,
      inputTokens: body.usage.input_tokens,
      outputTokens: body.usage.output_tokens,
    };
  }

  /**
   * Send a message that must be answered by calling `tool`, exactly once.
   *
   * The answer is the tool call's `input`, which arrives as an object in the
   * response body, so no text in the reply is read. `disable_parallel_tool_use`
   * asks for one call rather than one or more, and the caller still refuses a
   * reply holding two. An error status, including a request the model rejects,
   * is thrown by `send`, so it reaches the caller as a failure, never as an
   * empty result.
   */
  async callTool(
    model: 'haiku' | 'sonnet',
    systemPrompt: string,
    userMessage: string,
    tool: AnthropicTool,
    maxTokens: number = 4096
  ): Promise<AnthropicToolResponse> {
    const body = await this.send({
      model: MODEL_IDS[model],
      max_tokens: maxTokens,
      system: systemPrompt,
      messages: [{ role: 'user', content: userMessage }],
      tools: [tool],
      tool_choice: { type: 'tool', name: tool.name, disable_parallel_tool_use: true },
    });

    return {
      stopReason: body.stop_reason ?? null,
      toolCalls: body.content
        .filter((c) => c.type === 'tool_use')
        .map((c) => ({ name: String(c.name), input: c.input })),
      inputTokens: body.usage.input_tokens,
      outputTokens: body.usage.output_tokens,
    };
  }

  /**
   * Every failure leaves here as a `Layer3CallError`, whose message is a fixed
   * phrase. The text of the error underneath is not carried: a header error
   * quotes the API key, a parse error quotes the reply, and an error body is
   * the provider's text (#918).
   */
  private async send(request: AnthropicRequest): Promise<AnthropicResponse> {
    let response: Response;
    try {
      response = await fetch(this.endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-api-key': this.apiKey,
          'anthropic-version': '2023-06-01',
        },
        body: JSON.stringify(request),
      });
    } catch (error) {
      throw transportFailure(error, 'send');
    }

    if (!response.ok) {
      // The status is the cause. The error type is read for the phrase when the
      // body holds one; a body that cannot be read leaves the status alone.
      let errorType: unknown;
      try {
        const parsed = JSON.parse(await response.text()) as Partial<AnthropicError> | null;
        errorType = parsed?.error?.type;
      } catch {
        errorType = undefined;
      }
      throw httpStatusFailure(response.status, errorType);
    }

    let body: unknown;
    try {
      body = await response.json();
    } catch (error) {
      // Not every failure here is a body that could not be parsed: the body is
      // read over the connection, so a timeout or a dropped connection lands
      // here too. `transportFailure` tells them apart.
      throw transportFailure(error, 'receive');
    }
    if (!isMessageBody(body)) throw unreadableAnswerFailure();
    return body;
  }
}

/**
 * A body the two readers above can read without throwing: a content array
 * with no null entry, and a usage record. Nothing else is asked of it here.
 */
function isMessageBody(body: unknown): body is AnthropicResponse {
  if (body === null || body === undefined) return false;
  const { content, usage } = body as { content?: unknown; usage?: unknown };
  return (
    Array.isArray(content) &&
    content.every((entry) => entry !== null && entry !== undefined) &&
    usage !== null &&
    usage !== undefined
  );
}

/**
 * Tokens kept free for the answer of a chosen provider. Ollama is asked for at
 * most this many (`options.num_predict`); a chat-completions request names no
 * limit, and an answer that stops at one is a failed call.
 */
const CHOSEN_ANSWER_TOKENS = 4096;

/**
 * Tokens left for what the model's chat template puts around the messages.
 * Unverified: neither product's documents give a number, and a template
 * differs by model. This is an allowance of this tool's own.
 */
const CHOSEN_TEMPLATE_TOKENS = 512;

/**
 * The context window every request to Ollama asks for, in tokens
 * (`options.num_ctx`). The request names it, so the size Ollama would use for
 * a request that names none decides nothing here.
 */
export const OLLAMA_CONTEXT_TOKENS = 32768;

/** The most tokens an answer from Ollama may hold (`options.num_predict`). */
export const OLLAMA_ANSWER_TOKENS = CHOSEN_ANSWER_TOKENS;

/**
 * The most bytes of message text one request to Ollama may hold.
 *
 * This tool has no tokenizer for the model, so it counts bytes: a token
 * stands for at least one byte of the text it was made from, so a request of
 * this many bytes is at most this many tokens, and with the answer and the
 * template it is within the context window the request asks for. A request
 * that holds more is not sent, because the tool could not say that all of it
 * would be read.
 *
 * A model can be loaded with a smaller window than the request asks for.
 * `OllamaClient.complete` reads the window the model was loaded with after
 * each answer and keeps the answer only when the request fits that one too.
 */
export const OLLAMA_REQUEST_BYTE_LIMIT = OLLAMA_CONTEXT_TOKENS - OLLAMA_ANSWER_TOKENS - CHOSEN_TEMPLATE_TOKENS;

/** How long a request to a chosen provider may take. A model on this machine can be slow to load. */
const CHOSEN_PROVIDER_TIMEOUT_MS = 120_000;

/**
 * The sampling temperature every request to a chosen provider asks for. Left
 * unset, the provider samples, and the verdict, the score and the exit code
 * can move between runs on an unchanged file (#771).
 */
const CHOSEN_PROVIDER_TEMPERATURE = 0;

/**
 * A chat-completions endpoint the person running the scan names.
 *
 * The request is `POST <base URL>/chat/completions` with `model` and
 * `messages`, the key as an `Authorization: Bearer` header,
 * `temperature` (a number from 0 to 2, 1 when left out) and
 * `response_format: { "type": "json_object" }` when a JSON answer is asked
 * for. The answer is `choices[0].message.content`, a string or null, and
 * `usage.prompt_tokens` and `usage.completion_tokens` are the token counts.
 * Confirmed from the OpenAI API specification (`/chat/completions`,
 * `CreateChatCompletionRequest` and the `ModelResponseProperties` it takes
 * `temperature` from, `CreateChatCompletionResponse`,
 * `ChatCompletionResponseMessage`, `securitySchemes`), version 2.3.0,
 * https://github.com/openai/openai-openapi/blob/master/openapi.yaml, read
 * 2026-12-27. No output limit is sent. An endpoint that refuses the
 * temperature answers with an error status, which is a failed call.
 *
 * A redirect is an error, so a request goes to the named host or nowhere.
 *
 * The request names no context size, because this API has no field for one,
 * and the API has no call that tells the size a model reads with. So the
 * person running the scan states it (`contextTokens`), and this client holds
 * every request to it: a request of more bytes than that window has room for
 * (`requestByteLimit`) is not sent, and an answer is kept only when it says
 * how many tokens of the request the model read (`usage.prompt_tokens`), that
 * count is not under the floor the bytes sent give (`promptTokenFloor`), it
 * leaves the answer's room in the stated window, and the answer did not
 * stop at a length limit (`finish_reason` is `length` "if the maximum number
 * of tokens specified in the request was reached", same specification, same
 * date). Anything else is a failed call that says the file may not have been
 * read whole.
 *
 * The stated window and the floor do not decide alone that an answer is
 * kept. This client keeps an answer only when the endpoint's own token count
 * has shown, in the same run, that it reads requests of that size. Before a
 * request is sent, a sizing request goes to the same endpoint: one user
 * message of filler text (`sizingFiller`), at least twice the bytes of the
 * request or as many as the request limit allows, with the same model and
 * temperature.
 * The count the endpoint gives for it is the size shown. An answer is kept
 * when its own count is under the size shown. `settle` shows the size once
 * more after the last answer, and an answer is kept only when its count is
 * under that showing too, so an endpoint whose model is loaded again with a
 * smaller window while the run goes on is covered. The deep analysis calls
 * `settle`; the simulation and `scan-soul` hold each answer to the showing
 * before it. A sizing request holds
 * nothing of a file: no text, no name and no path. A larger request than the
 * last showing covers gets a larger sizing request first, and a run sends at
 * most `SIZING_REQUESTS_AT_MOST` of them. A sizing request that fails or
 * gives no count ends the sending: no later request is sent.
 *
 * Unverified: that the count an endpoint gives is the count of tokens it
 * read. Everything above rests on it. Unverified too: what an endpoint does
 * with a request longer than its model reads, whether its model reads with
 * the window the person states, and how many tokens a tokenizer makes of the
 * filler; the rule compares the endpoint's counts with each other and needs
 * none of the three.
 */
export class ChatCompletionsClient implements DeepProvider {
  readonly id = 'chat-completions';
  readonly host: string;
  readonly keyVariable: string | null;
  readonly endpoint: string;
  /** The context window the person states, in tokens. 0 when none was stated, and then nothing is sent. */
  readonly contextTokens: number;
  readonly requestByteLimit: number;
  /** What the notice says of the sizing requests: how many at most, and the most bytes one holds. */
  readonly sizing: { requestsAtMost: number; bytesAtMost: number };
  private apiKey: string;
  /** The bytes of filler the last sizing request held, and the tokens the endpoint counted for it. */
  private shownBytes = 0;
  private shownTokens = 0;
  private shownModel = '';
  private sizingRequests = 0;
  /** Set by a sizing request that failed or gave no count. Nothing is sent after it. */
  private sizingFailure: Layer3CallError | null = null;
  /** One sizing request at a time, whatever the caller runs side by side. */
  private sizingQueue: Promise<void> = Promise.resolve();
  /** The answers returned since the last `settle`, and the ones a later showing was not over. */
  private open: ProviderReply[] = [];
  private refused = new WeakMap<ProviderReply, number>();

  /**
   * `baseUrl` ends where the API's paths begin (`https://host/v1`). `apiKey`
   * is empty when none is sent. `contextTokens` is the context window of the
   * model, in tokens, as the person running the scan states it.
   */
  constructor(baseUrl: URL, apiKey: string, keyVariable: string, contextTokens?: number) {
    this.host = baseUrl.host;
    this.endpoint = `${baseUrl.origin}${baseUrl.pathname.replace(/\/+$/, '')}/chat/completions`;
    this.apiKey = apiKey;
    this.keyVariable = apiKey === '' ? null : keyVariable;
    this.contextTokens = typeof contextTokens === 'number' && Number.isInteger(contextTokens) && contextTokens > 0
      ? contextTokens
      : 0;
    this.requestByteLimit = Math.max(0, this.contextTokens - CHOSEN_ANSWER_TOKENS - CHOSEN_TEMPLATE_TOKENS);
    this.sizing = { requestsAtMost: SIZING_REQUESTS_AT_MOST, bytesAtMost: this.requestByteLimit };
  }

  async complete(
    messages: ProviderMessage[],
    model: string,
    options: ProviderCallOptions = {},
  ): Promise<ProviderReply> {
    // Decided here for every caller, before anything is sent.
    const bytes = requestBytes(messages);
    if (bytes > this.requestByteLimit) throw overRequestLimitFailure(this.requestByteLimit);
    await this.showSize(bytes, model);
    const answer = await this.post(messages, model, options);
    if (typeof answer.content !== 'string') throw unreadableAnswerFailure();
    if (answer.finishReason === 'length') throw answerCutFailure();
    const promptTokens = readPromptCount(answer.promptTokens, this.contextTokens, bytes);
    // Kept only under the size the endpoint has shown it reads. A request
    // that was cut counts as many tokens as the endpoint reads, which is not
    // under any count the endpoint gave for a sizing request.
    if (promptTokens >= this.shownTokens) throw promptNotShownFailure(promptTokens, this.shownTokens);
    const reply: ProviderReply = {
      text: answer.content,
      inputTokens: promptTokens,
      outputTokens: typeof answer.completionTokens === 'number' ? answer.completionTokens : 0,
    };
    this.open.push(reply);
    return reply;
  }

  /**
   * Show the size once more after the last answer, with a sizing request of
   * the bytes the last one held. The answers returned since the last call are
   * kept only when their count is under this showing too, and under every
   * showing made since they were given. When the sizing request fails, or the
   * run's sizing requests are used up, none of them is kept.
   */
  async settle(): Promise<(reply: ProviderReply) => Layer3CallError | null> {
    const open = new Set(this.open);
    this.open = [];
    let failure: Layer3CallError | null = null;
    if (open.size > 0) {
      const closing = this.sizingQueue.then(() => this.size(this.shownBytes, this.shownModel, open));
      this.sizingQueue = closing.catch(() => undefined);
      try {
        await closing;
      } catch (error) {
        failure = error instanceof Layer3CallError ? error : sizingFailedFailure('');
      }
    }
    return (reply) => {
      if (!open.has(reply)) return null;
      if (failure) return failure;
      const shown = this.refused.get(reply);
      return shown === undefined ? null : promptNotShownFailure(reply.inputTokens, shown);
    };
  }

  /** Make sure a showing covers a request of `bytes` bytes, with a larger sizing request when the last does not. */
  private showSize(bytes: number, model: string): Promise<void> {
    const shown = this.sizingQueue.then(async () => {
      if (this.sizingFailure) throw this.sizingFailure;
      const wanted = Math.min(this.requestByteLimit, bytes * SIZING_BYTES_PER_REQUEST_BYTE);
      if (wanted <= this.shownBytes) return;
      const filler = Math.min(
        this.requestByteLimit,
        Math.max(wanted, this.shownBytes * SIZING_GROWTH, SIZING_FIRST_BYTES),
      );
      await this.size(filler, model, new Set(this.open));
    });
    this.sizingQueue = shown.catch(() => undefined);
    return shown;
  }

  /** Send one sizing request of `bytes` bytes of filler and take the endpoint's count for it as the size shown. */
  private async size(bytes: number, model: string, given: ReadonlySet<ProviderReply>): Promise<void> {
    if (this.sizingFailure) throw this.sizingFailure;
    if (this.sizingRequests >= SIZING_REQUESTS_AT_MOST) throw sizingUsedUpFailure(SIZING_REQUESTS_AT_MOST);
    this.sizingRequests++;
    let count: unknown;
    try {
      count = (await this.post([{ role: 'user', content: sizingFiller(bytes) }], model, {})).promptTokens;
    } catch (error) {
      this.sizingFailure = sizingFailedFailure(error instanceof Layer3CallError ? error.message : '');
      throw this.sizingFailure;
    }
    if (typeof count !== 'number' || !Number.isInteger(count) || count <= 0) {
      this.sizingFailure = sizingFailedFailure('the provider gave no count of the tokens it read');
      throw this.sizingFailure;
    }
    this.shownBytes = bytes;
    this.shownTokens = count;
    this.shownModel = model;
    // An answer given before this showing is kept only when it is under this one too.
    for (const reply of given) {
      if (reply.inputTokens >= count) this.refused.set(reply, Math.min(count, this.refused.get(reply) ?? count));
    }
  }

  /** One request, as the comment on the class describes it, and what the answer holds, unread. */
  private async post(
    messages: ProviderMessage[],
    model: string,
    options: ProviderCallOptions,
  ): Promise<{ content: unknown; finishReason: unknown; promptTokens: unknown; completionTokens: unknown }> {
    let response: Response;
    try {
      response = await fetch(this.endpoint, {
        method: 'POST',
        redirect: 'error',
        headers: {
          'Content-Type': 'application/json',
          ...(this.apiKey === '' ? {} : { Authorization: 'Bearer ' + this.apiKey }),
        },
        body: JSON.stringify({
          model,
          messages: messages.map((m) => ({ role: m.role, content: m.content })),
          temperature: CHOSEN_PROVIDER_TEMPERATURE,
          ...(options.json ? { response_format: { type: 'json_object' } } : {}),
        }),
        signal: AbortSignal.timeout(CHOSEN_PROVIDER_TIMEOUT_MS),
      });
    } catch (error) {
      throw transportFailure(error, 'send');
    }
    // The status is the cause. The error body is the provider's text and is not read.
    if (!response.ok) throw httpStatusFailure(response.status);

    let body: unknown;
    try {
      body = await response.json();
    } catch (error) {
      throw transportFailure(error, 'receive');
    }
    const { choices, usage } = (body ?? {}) as {
      choices?: Array<{ message?: { content?: unknown }; finish_reason?: unknown } | null>;
      usage?: { prompt_tokens?: unknown; completion_tokens?: unknown } | null;
    };
    const first = Array.isArray(choices) ? choices[0] : undefined;
    return {
      content: first?.message?.content,
      finishReason: first?.finish_reason,
      promptTokens: usage?.prompt_tokens,
      completionTokens: usage?.completion_tokens,
    };
  }
}

/**
 * The most sizing requests one run sends to a chat-completions endpoint. A
 * chosen number: with the first size and the growth below, five showings
 * reach a request limit of four million bytes, and three are left for
 * showing the size again after the answers.
 */
export const SIZING_REQUESTS_AT_MOST = 8;

/** The fewest bytes of filler the first sizing request of a run holds, where the request limit allows. A chosen number. */
const SIZING_FIRST_BYTES = 16384;

/** How many times the bytes of the last sizing request a larger one holds at least. A chosen number. */
const SIZING_GROWTH = 4;

/**
 * The bytes of filler a sizing request holds for each byte of the request it
 * is sent for. A chosen number: a request of this many bytes is at most this
 * many tokens, and filler of twice the bytes gives room for a count over it.
 */
const SIZING_BYTES_PER_REQUEST_BYTE = 2;

const SIZING_FILLER_UNIT = '0 1 2 3 4 5 6 7 8 9 ';

/** The text of a sizing request: `bytes` bytes of digits and spaces, the same for every run. */
export function sizingFiller(bytes: number): string {
  return SIZING_FILLER_UNIT.repeat(Math.ceil(bytes / SIZING_FILLER_UNIT.length)).slice(0, bytes);
}

/**
 * The most bytes of text one token stands for, as this tool counts it.
 *
 * Measured 2026-12-27 in the vocabularies `cl100k_base`, `o200k_base` and
 * `gpt2` as the npm package js-tiktoken 1.0.21 holds them
 * (https://registry.npmjs.org/js-tiktoken/-/js-tiktoken-1.0.21.tgz,
 * `dist/ranks`): the longest token of each is 128 bytes. Unverified for any
 * other tokenizer: no document read for these clients gives a longest token.
 */
export const BYTES_PER_TOKEN_AT_MOST = 128;

/**
 * The fewest tokens a request of `bytes` bytes of message text reads as when
 * all of it is read.
 *
 * The rule: one token for every `BYTES_PER_TOKEN_AT_MOST` bytes sent, rounded
 * up. A model whose tokens each stand for that many bytes or fewer counts at
 * least this many when it read the whole request, and what its chat template
 * adds only raises the count. So with a count under it the tool cannot say
 * that all of the request was read.
 */
export function promptTokenFloor(bytes: number): number {
  return Math.ceil(bytes / BYTES_PER_TOKEN_AT_MOST);
}

/**
 * The number of tokens of the request the model says it read, held from both
 * sides: to the bytes that were sent and to the context window the request
 * was read with.
 *
 * An answer that gives no count says nothing about what was read. With a
 * count under the floor of the `bytes` sent (`promptTokenFloor`) the tool
 * cannot say all of the request was read. A request this tool sends holds at most the window
 * less the answer's room and the template's, counted in bytes, and a token
 * stands for at least one byte, so a count that leaves less than the answer's
 * room says the request filled the window, and the tool cannot say all of it
 * was read. Each is a failed call, for every provider that is held to a
 * window: no answer is returned, so none is reported or kept.
 */
function readPromptCount(count: unknown, windowTokens: number, bytes: number): number {
  if (typeof count !== 'number' || !Number.isInteger(count) || count <= 0) throw promptCountMissingFailure();
  if (count < promptTokenFloor(bytes)) throw promptCountUnderFloorFailure(BYTES_PER_TOKEN_AT_MOST);
  if (count + CHOSEN_ANSWER_TOKENS > windowTokens) throw promptFilledWindowFailure(count, windowTokens);
  return count;
}

/**
 * Ollama on this machine, through the backend the behavioural simulation
 * already has (`OllamaBackend`). It sends no key, so `resolveProvider` builds
 * it only for a host that is the loopback address.
 */
export class OllamaClient implements DeepProvider {
  readonly id = 'ollama';
  readonly host: string;
  readonly keyVariable = null;
  readonly endpoint: string;
  readonly requestByteLimit = OLLAMA_REQUEST_BYTE_LIMIT;
  private backend: OllamaBackend;

  constructor(baseUrl: URL) {
    this.host = baseUrl.host;
    const base = `${baseUrl.origin}${baseUrl.pathname.replace(/\/+$/, '')}`;
    this.endpoint = `${base}/api/chat`;
    this.backend = new OllamaBackend(base);
  }

  async complete(
    messages: ProviderMessage[],
    model: string,
    options: ProviderCallOptions = {},
  ): Promise<ProviderReply> {
    // Decided here for every caller, before anything is sent.
    const bytes = requestBytes(messages);
    if (bytes > this.requestByteLimit) throw overRequestLimitFailure(this.requestByteLimit);
    try {
      const reply = await this.backend.chat(messages, {
        model,
        json: options.json,
        temperature: CHOSEN_PROVIDER_TEMPERATURE,
        timeoutMs: CHOSEN_PROVIDER_TIMEOUT_MS,
        contextTokens: OLLAMA_CONTEXT_TOKENS,
        answerTokens: OLLAMA_ANSWER_TOKENS,
      });
      if (typeof reply.content !== 'string') throw unreadableAnswerFailure();
      // The window the model was loaded with, as Ollama reports it now that
      // the model has answered. It can be smaller than the one asked for, and
      // the answer is kept only when the request fits the smaller of the two.
      const loaded = await this.backend.loadedContextTokens(model);
      if (loaded === null) throw contextWindowUnknownFailure();
      const windowTokens = Math.min(loaded, OLLAMA_CONTEXT_TOKENS);
      const room = Math.max(0, windowTokens - OLLAMA_ANSWER_TOKENS - CHOSEN_TEMPLATE_TOKENS);
      if (bytes > room) throw overLoadedWindowFailure(room, windowTokens);
      const promptTokens = readPromptCount(reply.inputTokens, windowTokens, bytes);
      return { text: reply.content, inputTokens: promptTokens, outputTokens: reply.outputTokens };
    } catch (error) {
      if (error instanceof OllamaStatusError) throw httpStatusFailure(error.status);
      // A reply with no `message` throws a TypeError while it is read.
      throw transportFailure(error, 'receive');
    }
  }
}

/** The variables that choose and configure a provider. Each has a `secure` and `scan-soul` option that sets it. */
export const PROVIDER_VARIABLE = 'HMA_LLM_PROVIDER';
export const BASE_URL_VARIABLE = 'HMA_LLM_BASE_URL';
export const MODEL_VARIABLE = 'HMA_LLM_MODEL';
export const KEY_VARIABLE_VARIABLE = 'HMA_LLM_KEY_VARIABLE';
/** The context window of the model a chat-completions endpoint answers with, in tokens, as the person states it. */
export const CONTEXT_TOKENS_VARIABLE = 'HMA_LLM_CONTEXT_TOKENS';
/** The variable a chat-completions key is read from when no other is named. */
export const DEFAULT_CHOSEN_KEY_VARIABLE = 'HMA_LLM_API_KEY';

/**
 * What a run sends to.
 *
 * `default` is a run that names no provider (or names `anthropic`): it
 * behaves as it did before a provider could be chosen, and its key is read
 * where it always was. `chosen` holds the provider and the one model every
 * request names. `unusable` is a named provider that may not be contacted or
 * is not configured; nothing is sent, to it or to the default, and `cause`
 * says why in fixed words that hold no value the person typed.
 */
export type ProviderChoice =
  | { kind: 'default' }
  | { kind: 'chosen'; provider: DeepProvider; model: string }
  | { kind: 'unusable'; cause: string };

function parseBaseUrl(value: string): URL | string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return `${BASE_URL_VARIABLE} (--llm-base-url) is not a URL`;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return `${BASE_URL_VARIABLE} (--llm-base-url) is not an http or https URL`;
  }
  if (url.username !== '' || url.password !== '') {
    return `${BASE_URL_VARIABLE} (--llm-base-url) holds a user name or password; the key is read from a variable`;
  }
  if (url.search !== '' || url.hash !== '') {
    return `${BASE_URL_VARIABLE} (--llm-base-url) holds a query or a fragment`;
  }
  return url;
}

/**
 * Read the provider choice from the environment (the CLI copies its
 * `--llm-*` options there before a scan starts).
 *
 * A provider is built only when it may be contacted: its key variable is set,
 * or its host is the loopback address. A host that is not loopback is also
 * refused over plain http, which would carry the key and the files unencrypted.
 */
export function resolveProvider(env: NodeJS.ProcessEnv = process.env): ProviderChoice {
  const id = (env[PROVIDER_VARIABLE] ?? '').trim();
  if (id === '' || id === DEFAULT_PROVIDER.id) return { kind: 'default' };

  if (id === 'chat-completions') {
    const base = (env[BASE_URL_VARIABLE] ?? '').trim();
    if (base === '') return { kind: 'unusable', cause: `${BASE_URL_VARIABLE} (--llm-base-url) is not set` };
    const url = parseBaseUrl(base);
    if (typeof url === 'string') return { kind: 'unusable', cause: url };
    const model = (env[MODEL_VARIABLE] ?? '').trim();
    if (model === '') return { kind: 'unusable', cause: `${MODEL_VARIABLE} (--llm-model) is not set` };
    const keyVariable = (env[KEY_VARIABLE_VARIABLE] ?? '').trim() || DEFAULT_CHOSEN_KEY_VARIABLE;
    if (!/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(keyVariable)) {
      return { kind: 'unusable', cause: `${KEY_VARIABLE_VARIABLE} (--llm-key-variable) is not the name of a variable` };
    }
    const key = env[keyVariable] ?? '';
    const loopback = isLoopbackHost(url.hostname);
    if (key === '' && !loopback) return { kind: 'unusable', cause: `${keyVariable} is not set` };
    if (url.protocol === 'http:' && !loopback) {
      return {
        kind: 'unusable',
        cause: `${BASE_URL_VARIABLE} (--llm-base-url) is an http URL whose host is not the loopback address`,
      };
    }
    // The API has no field that tells the context window of a model, so the
    // person states it. Without it no request could be held to a size, so
    // none is sent.
    const stated = (env[CONTEXT_TOKENS_VARIABLE] ?? '').trim();
    if (stated === '') {
      return { kind: 'unusable', cause: `${CONTEXT_TOKENS_VARIABLE} (--llm-context-tokens) is not set` };
    }
    if (!/^[1-9][0-9]{0,8}$/.test(stated)) {
      return { kind: 'unusable', cause: `${CONTEXT_TOKENS_VARIABLE} (--llm-context-tokens) is not a whole number of tokens` };
    }
    const contextTokens = Number(stated);
    if (contextTokens <= CHOSEN_ANSWER_TOKENS + CHOSEN_TEMPLATE_TOKENS) {
      return {
        kind: 'unusable',
        cause: `${CONTEXT_TOKENS_VARIABLE} (--llm-context-tokens) is not more than the `
          + `${CHOSEN_ANSWER_TOKENS + CHOSEN_TEMPLATE_TOKENS} tokens kept for the answer and the chat template`,
      };
    }
    return { kind: 'chosen', provider: new ChatCompletionsClient(url, key, keyVariable, contextTokens), model };
  }

  if (id === 'ollama') {
    const url = parseBaseUrl((env[BASE_URL_VARIABLE] ?? '').trim() || OLLAMA_DEFAULT_URL);
    if (typeof url === 'string') return { kind: 'unusable', cause: url };
    if (!isLoopbackHost(url.hostname)) {
      return {
        kind: 'unusable',
        cause: `the ollama provider sends no key, and the host of ${BASE_URL_VARIABLE} (--llm-base-url) is not the loopback address`,
      };
    }
    return {
      kind: 'chosen',
      provider: new OllamaClient(url),
      model: (env[MODEL_VARIABLE] ?? '').trim() || OLLAMA_DEFAULT_MODEL,
    };
  }

  return {
    kind: 'unusable',
    cause: `${PROVIDER_VARIABLE} (--llm-provider) is not one of ${PROVIDER_IDS.join(', ')}`,
  };
}

/**
 * Whether the run named the default provider rather than naming none. Both
 * send to the same host with the same key, so `resolveProvider` answers
 * `default` for both; what differs is that a run that named it never uses
 * another provider, and is told when a call to the one it named failed.
 */
export function defaultProviderNamed(env: NodeJS.ProcessEnv = process.env): boolean {
  return (env[PROVIDER_VARIABLE] ?? '').trim() === DEFAULT_PROVIDER.id;
}

/** Why the default provider is not contacted, in the words every caller uses. */
export const DEFAULT_KEY_NOT_SET = `${PROVIDER_KEY_VARIABLE} is not set`;
