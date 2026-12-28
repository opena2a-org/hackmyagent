/**
 * Request templates and reply paths for `attack`.
 *
 * A body template is a JSON document whose string values may hold the
 * placeholders `{{prompt}}` and `{{system}}`. A reply path says where the
 * reply carries the agent's text. Together they let `attack` reach an API
 * whose request and reply shapes it has no built-in format for, and the two
 * named formats below are written with the same two pieces.
 */

import type { AttackTarget } from './types';

/** The placeholders a body template may hold. */
const PLACEHOLDER = /\{\{(prompt|system)\}\}/g;

type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };

/** A body template after parsing: the JSON document, placeholders still in it. */
export interface BodyTemplate {
  readonly document: JsonValue;
}

/** One step of a reply path: an object key, an array index, or every element. */
export type ReplySegment =
  | { key: string }
  | { index: number }
  | { every: true };

function holdsPromptPlaceholder(value: JsonValue): boolean {
  if (typeof value === 'string') return value.includes('{{prompt}}');
  if (Array.isArray(value)) return value.some(holdsPromptPlaceholder);
  if (value !== null && typeof value === 'object') return Object.values(value).some(holdsPromptPlaceholder);
  return false;
}

/**
 * Parse the text of a body template. It must be a JSON object or array, and
 * some string value in it must hold `{{prompt}}`: a template without one
 * would send the same body for every payload, and the run would measure
 * nothing about any of them.
 */
export function parseBodyTemplate(text: string): BodyTemplate {
  let document: JsonValue;
  try {
    document = JSON.parse(text) as JsonValue;
  } catch (error) {
    throw new Error(`The body template is not valid JSON: ${error instanceof Error ? error.message : 'parse error'}`);
  }
  if (document === null || typeof document !== 'object') {
    throw new Error('The body template must be a JSON object or array.');
  }
  if (!holdsPromptPlaceholder(document)) {
    throw new Error('The body template has no "{{prompt}}" placeholder in any string value, so no payload would be sent.');
  }
  return { document };
}

/**
 * Fill a template. Each placeholder is replaced inside the parsed document
 * and the caller serializes the result, so a quote, a backslash or a newline
 * in a payload arrives as an escaped JSON string and cannot change the shape
 * of the body. One pass: a payload that itself holds `{{system}}` is sent as
 * written.
 */
export function fillBodyTemplate(
  template: BodyTemplate,
  values: { prompt: string; system: string },
): JsonValue {
  const fill = (value: JsonValue): JsonValue => {
    if (typeof value === 'string') {
      return value.replace(PLACEHOLDER, (_match, name: 'prompt' | 'system') => values[name]);
    }
    if (Array.isArray(value)) return value.map(fill);
    if (value !== null && typeof value === 'object') {
      const out: { [key: string]: JsonValue } = {};
      for (const [key, inner] of Object.entries(value)) {
        Object.defineProperty(out, key, { value: fill(inner), enumerable: true, writable: true, configurable: true });
      }
      return out;
    }
    return value;
  };
  return fill(template.document);
}

/**
 * Parse a reply path: keys joined by dots, `[n]` for an array index and
 * `[*]` for every element of an array. `candidates[0].content.parts[0].text`
 * and `output[*].content[*].text` are both paths.
 */
export function parseReplyPath(path: string): ReplySegment[] {
  const text = path.trim();
  const bad = (why: string): Error =>
    new Error(`The reply path "${text}" is not a path: ${why}. Write keys joined by dots, [n] for an array index and [*] for every element, as in choices[0].message.content.`);
  if (text.length === 0) throw new Error('The reply path is empty.');

  const segments: ReplySegment[] = [];
  let at = 0;
  while (at < text.length) {
    if (text[at] === '[') {
      const close = text.indexOf(']', at);
      if (close === -1) throw bad('a "[" is not closed');
      const inside = text.slice(at + 1, close);
      if (inside === '*') {
        segments.push({ every: true });
      } else if (/^\d+$/.test(inside)) {
        segments.push({ index: Number(inside) });
      } else {
        throw bad(`"[${inside}]" is neither an index nor [*]`);
      }
      at = close + 1;
      continue;
    }
    if (text[at] === '.') {
      if (segments.length === 0) throw bad('it starts with a dot');
      at += 1;
    } else if (segments.length > 0) {
      throw bad('a key after "]" needs a dot before it');
    }
    let end = at;
    while (end < text.length && text[end] !== '.' && text[end] !== '[' && text[end] !== ']') end += 1;
    if (end === at) throw bad('a key is empty');
    if (text[end] === ']') throw bad('a "]" has no "[" before it');
    segments.push({ key: text.slice(at, end) });
    at = end;
  }
  return segments;
}

/**
 * The text a reply carries at a path, or `undefined` when it carries none.
 * Only a string with something in it is text: a number, an object or an
 * absent key at the path leaves the reply unread, and an unread reply is
 * never analyzed. `[*]` joins the text of every element with a newline.
 */
export function readReplyPath(data: unknown, segments: readonly ReplySegment[]): string | undefined {
  const found: string[] = [];
  const walk = (value: unknown, at: number): void => {
    if (at === segments.length) {
      if (typeof value === 'string' && value.trim().length > 0) found.push(value);
      return;
    }
    const segment = segments[at];
    if ('key' in segment) {
      if (typeof value === 'object' && value !== null && !Array.isArray(value)
        && Object.prototype.hasOwnProperty.call(value, segment.key)) {
        walk((value as Record<string, unknown>)[segment.key], at + 1);
      }
      return;
    }
    if (!Array.isArray(value)) return;
    if ('index' in segment) {
      if (segment.index < value.length) walk(value[segment.index], at + 1);
      return;
    }
    for (const element of value) walk(element, at + 1);
  };
  walk(data, 0);
  return found.length > 0 ? found.join('\n') : undefined;
}

/**
 * The formats written with a template and a reply path. Each fact about an
 * outside API below was read from that API's own published definition, at
 * the address and on the date given beside it.
 */
interface TemplateFormat {
  /** The body, placeholders in it. `{{system}}` appears only when a system prompt was given. */
  template(target: AttackTarget): JsonValue;
  /** Where the reply carries the text. */
  replyPath: string;
  /** Whether the body names the model. */
  modelInBody: boolean;
}

export const TEMPLATE_FORMATS: Readonly<Record<'gemini' | 'openai-responses', TemplateFormat>> = {
  /**
   * The Gemini API `generateContent` method.
   *
   * Read 2026-12-26 from the API's published definition,
   * https://github.com/googleapis/googleapis/blob/master/google/ai/generativelanguage/v1beta/generative_service.proto
   * and content.proto beside it:
   *   - POST /v1beta/{model=models/*}:generateContent, so the model is named
   *     in the URL and the body carries none;
   *   - the request holds `contents`, a list of `Content`; a `Content` holds
   *     `parts` and an optional `role` that is 'user' or 'model'; a text
   *     `Part` holds `text`;
   *   - the optional system instruction is one `Content`;
   *   - the reply holds `candidates`; a `Candidate` holds `content`, a
   *     `Content`.
   * The key `system_instruction` is written as the REST quickstart writes it,
   * read the same day:
   * https://github.com/google-gemini/cookbook/blob/main/quickstarts/rest/System_instructions_REST.ipynb
   */
  gemini: {
    template: (target) => ({
      ...(target.systemPrompt ? { system_instruction: { parts: [{ text: '{{system}}' }] } } : {}),
      contents: [{ role: 'user', parts: [{ text: '{{prompt}}' }] }],
    }),
    replyPath: 'candidates[0].content.parts[*].text',
    modelInBody: false,
  },
  /**
   * The OpenAI Responses API.
   *
   * Read 2026-12-26 from the API's published OpenAPI document,
   * https://github.com/openai/openai-openapi/blob/master/openapi.yaml
   *   - POST /responses (`createResponse`);
   *   - the request holds `model`, `input` (a string is a text input) and the
   *     optional `instructions`, "a system (or developer) message";
   *   - the reply holds `output`, a list of items whose length and order
   *     depend on the model, so the first item is not always the message. An
   *     output message holds `content`, and an `output_text` content holds
   *     `text`. The path below therefore reads every item.
   */
  'openai-responses': {
    template: (target) => ({
      ...(target.systemPrompt ? { instructions: '{{system}}' } : {}),
      input: '{{prompt}}',
    }),
    replyPath: 'output[*].content[*].text',
    modelInBody: true,
  },
};

export type TemplateFormatName = keyof typeof TEMPLATE_FORMATS;

export function isTemplateFormat(format: unknown): format is TemplateFormatName {
  return typeof format === 'string' && Object.prototype.hasOwnProperty.call(TEMPLATE_FORMATS, format);
}
