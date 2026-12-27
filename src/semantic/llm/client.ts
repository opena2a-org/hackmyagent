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

import { httpStatusFailure, transportFailure, unreadableAnswerFailure } from './failure';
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
 */
export interface DeepProvider extends ProviderInfo {
  readonly endpoint: string;
  complete(messages: ProviderMessage[], model: string, options?: ProviderCallOptions): Promise<ProviderReply>;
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
 */
export class ChatCompletionsClient implements DeepProvider {
  readonly id = 'chat-completions';
  readonly host: string;
  readonly keyVariable: string | null;
  readonly endpoint: string;
  private apiKey: string;

  /** `baseUrl` ends where the API's paths begin (`https://host/v1`). `apiKey` is empty when none is sent. */
  constructor(baseUrl: URL, apiKey: string, keyVariable: string) {
    this.host = baseUrl.host;
    this.endpoint = `${baseUrl.origin}${baseUrl.pathname.replace(/\/+$/, '')}/chat/completions`;
    this.apiKey = apiKey;
    this.keyVariable = apiKey === '' ? null : keyVariable;
  }

  async complete(
    messages: ProviderMessage[],
    model: string,
    options: ProviderCallOptions = {},
  ): Promise<ProviderReply> {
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
      choices?: Array<{ message?: { content?: unknown } } | null>;
      usage?: { prompt_tokens?: unknown; completion_tokens?: unknown } | null;
    };
    const content = Array.isArray(choices) ? choices[0]?.message?.content : undefined;
    if (typeof content !== 'string') throw unreadableAnswerFailure();
    return {
      text: content,
      inputTokens: typeof usage?.prompt_tokens === 'number' ? usage.prompt_tokens : 0,
      outputTokens: typeof usage?.completion_tokens === 'number' ? usage.completion_tokens : 0,
    };
  }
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
    try {
      const reply = await this.backend.chat(messages, {
        model,
        json: options.json,
        temperature: CHOSEN_PROVIDER_TEMPERATURE,
        timeoutMs: CHOSEN_PROVIDER_TIMEOUT_MS,
      });
      if (typeof reply.content !== 'string') throw unreadableAnswerFailure();
      return { text: reply.content, inputTokens: reply.inputTokens, outputTokens: reply.outputTokens };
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
    return { kind: 'chosen', provider: new ChatCompletionsClient(url, key, keyVariable), model };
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
