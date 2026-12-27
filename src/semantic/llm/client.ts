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
  requestNotShownFailure,
  answerNotShownAgainFailure,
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
 * person running the scan states it (`contextTokens`), and this client
 * decides from the bytes of each request, which it counts itself, whether
 * the request is sent:
 *
 * 1. A token stands for at least one byte. So a request of B bytes of
 *    message text is at most B tokens, plus what the chat template adds
 *    (`CHOSEN_TEMPLATE_TOKENS`).
 * 2. A sizing request is one user message of filler text (`sizingFiller`)
 *    with the same model and temperature. When the endpoint answers it and
 *    gives the count N of tokens it read, the endpoint has read N tokens in
 *    one request. N is the size shown.
 * 3. A request is sent only when
 *    `B + CHOSEN_TEMPLATE_TOKENS + CHOSEN_ANSWER_TOKENS <= size shown`
 *    (`tokensAtMost`). This is decided after the showing and before the
 *    request is sent. A request over it is not sent: the call fails and says
 *    both numbers.
 *
 * The largest count a sizing request is aimed at is the stated window less
 * the answer's room, so a request of more bytes than that count less both
 * rooms (`requestByteLimit`) is never sent. The first sizing request of a
 * run holds at most `SIZING_FIRST_BYTES` bytes of filler. Its count gives the tokens
 * the endpoint counts for each byte of filler, and a later sizing request is
 * sized from it so that its own count reaches the number of point 3 for the
 * request it is sent for, and is not over the stated window less the
 * answer's room (`fillerBytes`). A sizing request holds at most
 * `sizing.bytesAtMost` bytes. When the count still does not reach the
 * number, the request is not sent. A sizing request holds nothing of a file:
 * no text, no name and no path. A run sends at most
 * `SIZING_REQUESTS_AT_MOST` of them. A sizing request that fails or gives no
 * count ends the sending: no later request is sent.
 *
 * `settle` shows the size once more after the last answer, with a sizing
 * request aimed at the largest request answered. An answer given before it is kept
 * only when the bytes of its request, with both rooms, are not over that
 * later showing, so an endpoint whose model is loaded again with a smaller
 * window while the run goes on is covered. The deep analysis calls `settle`;
 * the simulation and `scan-soul` send each request under the showing before
 * it.
 *
 * An answer is refused as well, each for its own reason, when it does not
 * say how many tokens of the request the model read (`usage.prompt_tokens`),
 * when that count is under the floor the bytes sent give
 * (`promptTokenFloor`), when it leaves no room for the answer in the stated
 * window, and when the answer stopped at a length limit (`finish_reason` is
 * `length` "if the maximum number of tokens specified in the request was
 * reached", same specification, same date). Each is a failed call that says
 * the file may not have been read whole.
 *
 * Unverified: that the count an endpoint gives for a sizing request is the
 * number of tokens it read. The rule rests on it.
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
  /** The most tokens a sizing request is aimed at: the stated window less the answer's room. */
  private sizingTokensAtMost: number;
  /** The last sizing request: its bytes of filler and the tokens the endpoint counted for it, the size shown. */
  private shownBytes = 0;
  private shownTokens = 0;
  private shownModel = '';
  /** The first sizing request of the run: its bytes of filler and the tokens counted for it. */
  private first: { bytes: number; tokens: number } | null = null;
  /** The largest count a sizing request was aimed at, and the count the last one was aimed at. */
  private aimedTokens = 0;
  private lastAim = 0;
  /** The fewest tokens of a request that a sizing request aimed at just that number did not show. */
  private notShownFrom = Infinity;
  private sizingRequests = 0;
  /** Set by a sizing request that failed or gave no count. Nothing is sent after it. */
  private sizingFailure: Layer3CallError | null = null;
  /** One sizing request at a time, whatever the caller runs side by side. */
  private sizingQueue: Promise<void> = Promise.resolve();
  /** The answers returned since the last `settle`, each with `tokensAtMost` of its request. */
  private open = new Map<ProviderReply, number>();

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
    this.sizingTokensAtMost = Math.max(0, this.contextTokens - CHOSEN_ANSWER_TOKENS);
    this.requestByteLimit = Math.max(0, this.sizingTokensAtMost - CHOSEN_ANSWER_TOKENS - CHOSEN_TEMPLATE_TOKENS);
    this.sizing = {
      requestsAtMost: SIZING_REQUESTS_AT_MOST,
      bytesAtMost: this.sizingTokensAtMost * SIZING_BYTES_PER_TOKEN_AT_MOST,
    };
  }

  async complete(
    messages: ProviderMessage[],
    model: string,
    options: ProviderCallOptions = {},
  ): Promise<ProviderReply> {
    // Decided here for every caller, before anything is sent, from the bytes
    // of the request alone.
    const bytes = requestBytes(messages);
    if (bytes > this.requestByteLimit) throw overRequestLimitFailure(this.requestByteLimit);
    const atMost = tokensAtMost(bytes);
    await this.showSize(atMost, model);
    if (atMost > this.shownTokens) throw requestNotShownFailure(atMost, this.shownTokens);
    const answer = await this.post(messages, model, options);
    if (typeof answer.content !== 'string') throw unreadableAnswerFailure();
    if (answer.finishReason === 'length') throw answerCutFailure();
    const promptTokens = readPromptCount(answer.promptTokens, this.contextTokens, bytes);
    const reply: ProviderReply = {
      text: answer.content,
      inputTokens: promptTokens,
      outputTokens: typeof answer.completionTokens === 'number' ? answer.completionTokens : 0,
    };
    this.open.set(reply, atMost);
    return reply;
  }

  /**
   * Show the size once more after the last answer, with a sizing request
   * aimed at the largest request answered since the last call. Each of those
   * answers is kept only when the bytes of its request, with both rooms, are
   * not over this showing. When the sizing request fails, or the run's
   * sizing requests are used up, none of them is kept.
   */
  async settle(): Promise<(reply: ProviderReply) => Layer3CallError | null> {
    const open = this.open;
    this.open = new Map();
    let failure: Layer3CallError | null = null;
    let shown = 0;
    if (open.size > 0) {
      const closing = this.sizingQueue.then(async () => {
        await this.size(this.fillerBytes(Math.max(...open.values())), this.shownModel);
        shown = this.shownTokens;
      });
      this.sizingQueue = closing.catch(() => undefined);
      try {
        await closing;
      } catch (error) {
        failure = error instanceof Layer3CallError ? error : sizingFailedFailure('');
      }
    }
    return (reply) => {
      const atMost = open.get(reply);
      if (atMost === undefined) return null;
      if (failure) return failure;
      return atMost > shown ? answerNotShownAgainFailure(atMost, shown) : null;
    };
  }

  /**
   * Make sure the size shown covers a request of at most `atMost` tokens,
   * with one more sizing request, or two, when the last does not. The first
   * is aimed at `atMost` or, when that is more, at `SIZING_GROWTH` times the
   * largest count aimed at so far, so that a run of growing requests needs
   * few of them. When its count falls short, one is aimed at `atMost`
   * itself. When that falls short too, no sizing request is sent again for
   * a request of that size or a larger one. The caller then finds the size
   * shown under `atMost` and does not send.
   */
  private showSize(atMost: number, model: string): Promise<void> {
    const shown = this.sizingQueue.then(async () => {
      if (this.sizingFailure) throw this.sizingFailure;
      if (atMost <= this.shownTokens) return;
      if (this.first === null) {
        // A token is at least one byte, so this many bytes with the template
        // are not over the most tokens a sizing request is aimed at.
        await this.size(this.fillerBytes(0), model);
        this.first = { bytes: this.shownBytes, tokens: this.shownTokens };
        if (atMost <= this.shownTokens) return;
      }
      if (atMost >= this.notShownFrom) return;
      if (atMost > this.aimedTokens) {
        await this.aimAt(Math.min(this.sizingTokensAtMost, Math.max(atMost, this.aimedTokens * SIZING_GROWTH)), model);
        if (atMost <= this.shownTokens) return;
      }
      if (this.lastAim !== atMost) await this.aimAt(atMost, model);
      if (atMost > this.shownTokens) this.notShownFrom = atMost;
    });
    this.sizingQueue = shown.catch(() => undefined);
    return shown;
  }

  /** Send a sizing request aimed at a count of `aim` tokens. */
  private async aimAt(aim: number, model: string): Promise<void> {
    this.aimedTokens = Math.max(this.aimedTokens, aim);
    this.lastAim = aim;
    await this.size(this.fillerBytes(aim), model);
  }

  /**
   * The bytes of filler of a sizing request aimed at a count of `aim`
   * tokens, from the tokens the endpoint counted for each byte of the first
   * sizing request. That count held the template's tokens too, an unknown
   * number taken to be at most `CHOSEN_TEMPLATE_TOKENS`. The bytes are
   * enough for the count to reach `aim` when that many of the first count
   * were the template's, and never more than the bytes that count as the
   * stated window less the answer's room when none were.
   */
  private fillerBytes(aim: number): number {
    if (this.first === null) return Math.max(1, Math.min(SIZING_FIRST_BYTES, this.sizingTokensAtMost - CHOSEN_TEMPLATE_TOKENS));
    const { bytes: firstBytes, tokens: firstTokens } = this.first;
    const filler = firstTokens - CHOSEN_TEMPLATE_TOKENS;
    return Math.max(1, Math.min(
      filler > 0 ? Math.ceil((aim * firstBytes) / filler) : this.sizing.bytesAtMost,
      Math.floor((this.sizingTokensAtMost * firstBytes) / firstTokens),
      this.sizing.bytesAtMost,
    ));
  }

  /** Send one sizing request of `bytes` bytes of filler and take the endpoint's count for it as the size shown. */
  private async size(bytes: number, model: string): Promise<void> {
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
 * chosen number.
 */
export const SIZING_REQUESTS_AT_MOST = 8;

/** The bytes of filler the first sizing request of a run holds, where the stated window allows. A chosen number. */
const SIZING_FIRST_BYTES = 32768;

/** How many times the largest count aimed at so far a larger sizing request is aimed at, at least. A chosen number. */
const SIZING_GROWTH = 4;

/**
 * The most bytes of filler a sizing request holds for each token it is aimed
 * at. A chosen number. An endpoint that counts fewer tokens for the filler
 * cannot show the largest size, and a request it has not shown is not sent.
 */
const SIZING_BYTES_PER_TOKEN_AT_MOST = 4;

/**
 * The most tokens a request of `bytes` bytes of message text can be read as,
 * with room for its answer: one token for each byte, the chat template's
 * allowance and the answer's room. A request is sent only when this is not
 * over the size the endpoint has shown.
 */
export function tokensAtMost(bytes: number): number {
  return bytes + CHOSEN_TEMPLATE_TOKENS + CHOSEN_ANSWER_TOKENS;
}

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
