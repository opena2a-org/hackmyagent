/**
 * Evidence for the structural detectors (Layer 2).
 *
 * A detector that saw a specific line of a file records it here as positive
 * evidence: the 1-based line, the line as written with every credential on it
 * masked, and why it is dangerous. `toSecurityFinding` resolves a finding's
 * line from that evidence, so the finding renders `<file>:<N>` and a
 * `Verify:` command.
 *
 * One step records a source line: `recordSourceLines`. No detector puts a
 * line of a scanned file into evidence any other way, and
 * `__tests__/semantic/source-line-evidence-step.test.ts` holds the detectors
 * to that.
 *
 * What the step masks
 * -------------------
 * A line of a JSON config can hold more than the value its finding is about:
 * a server entry written on one line holds its args and its env block, and a
 * config written on one line holds every entry. So the step does not mask
 * "the value this finding is about"; it masks every credential value the
 * FILE declares wherever it appears on the line:
 *   - every value of an `env`, `environment` or `headers` block, at any depth
 *     (an MCP server entry's, and the top-level `env` of a settings file);
 *   - every value of a member whose name names a credential (`apiKey`,
 *     `password`, `authToken`, ...);
 *   - in an `args` list, the argument after a credential flag (`--token`),
 *     the value given to a credential flag or variable inside one argument
 *     (`--api-key=<v>`, `API_TOKEN=<v>`), and every credential-shaped
 *     argument (`secret-args.ts`, shared with SEM-MCP-003);
 *   - the same inside any other string of the file (a `command`, a
 *     permission entry);
 *   - the password of any URL on the line.
 * A value is replaced by `[REDACTED]`. Where the line holds it as the value
 * of its key (`"API_KEY": "<v>"`) only the value is replaced, at any length,
 * so the masked line still shows the key, the flag and where the value was;
 * elsewhere on the line a value is replaced as a whole JSON string from 4
 * characters and as free-standing text from 6.
 *
 * What it masked is attached to the evidence (`attachSourceLineMasking`), and
 * the report boundary (`emitFinding`) derives the finding's
 * `redactionStatus` from that record. A detector never writes a status.
 *
 * Which findings carry evidence
 * -----------------------------
 * POSITIVE findings point at text that is in the file, and carry positive
 * evidence:
 *   SEM-MCP-001 (overprivileged scope), SEM-MCP-002 (sandbox bypass),
 *   SEM-MCP-003 (secret in args), SEM-MCP-004 (wildcard), SEM-MCP-007
 *   (typosquatted package), SEM-MCP-008 (bootstrap script),
 *   SEM-PERM-001 (allow: ["*"]), SEM-PERM-003 (write outside the project),
 *   SEM-CRED-001 (password in a URL), SEM-CRED-004 (secret in an MCP env
 *   block), SEM-INST-001 (bounded permissive instruction).
 *
 * ABSENCE and AGGREGATE findings have no single line to cite and are left
 * UNLOCATED on purpose, with no `line` and no `evidence`:
 *   SEM-MCP-005 and SEM-MCP-006 are properties of the whole set of servers
 *   (a capability chain across servers; a server count), SEM-INST-003 is the
 *   absence of security guidance anywhere in the file, SEM-INST-004 is the
 *   size of the whole file, and SEM-PERM-002 is reported for the absence of a
 *   restriction on the Bash grant. A line chosen for any of them would be a
 *   citation the reader cannot check against the finding.
 *
 * A detector never guesses: when it cannot say which line a finding is about,
 * it records no evidence, and the finding stays unlocated.
 */

import type { Evidence, PositiveEvidence } from '../../types/finding-evidence';
import type { ShapeId } from '../../types/credential-format';
import {
  SOURCE_LINE_MASK,
  attachSourceLineMasking,
  maskUrlPasswords,
} from '../../types/source-line-mask';
import { secretArgValues, secretValuesInText } from './secret-args';
// `mcp-config.ts` imports this module too. Both read the other's exports only
// when a file is analyzed, never while loading, so the cycle is inert.
import { SECRET_ARG_PATTERNS } from './mcp-config';

/** The longest line recorded as evidence; a minified config can be one huge line. */
const MAX_EVIDENCE_CHARS = 500;

/**
 * Floors for masking a value away from its key. A value that stands as its
 * key's value (`"KEY": "<v>"`) is masked there at any length; elsewhere on the line
 * it is masked as a whole JSON string from 4 characters and as free-standing
 * text from 6, so a short config value (`"1"`, `"*"`) does not mask the same
 * characters in an unrelated key or grant.
 */
const MIN_JSON_STRING_CHARS = 4;
const MIN_FREE_STANDING_CHARS = 6;

/** Blocks whose every value is masked. */
const VALUE_BLOCK_KEYS = new Set(['env', 'environment', 'headers']);

/** A member name that names a credential, at any case and in camel, snake or kebab spelling. */
const SECRET_MEMBER_NAME =
  /(?:token|secret|passw(?:or)?d|passwd|pwd|api[-_]?key|apikey|access[-_]?key|private[-_]?key|credential|authorization|bearer|cookie)|^(?:key|auth|pass)$|[-_](?:key|auth|pass)$/i;

/** Containers deeper than this are not walked; JSON.parse accepts nesting no config needs. */
const MAX_WALK_DEPTH = 64;

/** A credential value the file declares, with the key it is the value of when it has one. */
interface DeclaredValue {
  value: string;
  key?: string;
}

interface FileValues {
  /** Values that stand as the value of a key: masked as that pair at any length. */
  pairs: DeclaredValue[];
  /** Every value, longest first: masked as a JSON string, and free-standing when long enough. */
  values: string[];
}

/**
 * The lines and declared values of the content last asked about. A file can
 * carry thousands of findings, and each would otherwise split and parse the
 * whole text again.
 */
let cachedContent: string | undefined;
let cachedLines: string[] = [];
let cachedValues: FileValues = { pairs: [], values: [] };

function linesOf(content: string): string[] {
  prime(content);
  return cachedLines;
}

function valuesOf(content: string): FileValues {
  prime(content);
  return cachedValues;
}

function prime(content: string): void {
  if (cachedContent === content) return;
  cachedLines = content.split('\n');
  cachedValues = declaredValues(content);
  cachedContent = content;
}

/**
 * Every credential value the content declares, read from its parsed JSON.
 * Content that is not JSON declares none; its lines are still masked for URL
 * passwords and for the values a detector names.
 */
function declaredValues(content: string): FileValues {
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    return { pairs: [], values: [] };
  }
  const pairs: DeclaredValue[] = [];
  const values: string[] = [];
  const stack: Array<{ node: unknown; depth: number }> = [{ node: parsed, depth: 0 }];
  while (stack.length > 0) {
    const { node, depth } = stack.pop()!;
    if (typeof node === 'string') {
      values.push(...secretValuesInText(node));
      continue;
    }
    if (node === null || typeof node !== 'object' || depth > MAX_WALK_DEPTH) continue;
    if (Array.isArray(node)) {
      for (const item of node) stack.push({ node: item, depth: depth + 1 });
      continue;
    }
    for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
      if (VALUE_BLOCK_KEYS.has(key.toLowerCase()) && value !== null && typeof value === 'object' && !Array.isArray(value)) {
        for (const [blockKey, blockValue] of Object.entries(value as Record<string, unknown>)) {
          if (typeof blockValue === 'string' && blockValue !== '') {
            pairs.push({ key: blockKey, value: blockValue });
            values.push(blockValue);
          }
        }
      } else if (key === 'args' && Array.isArray(value)) {
        values.push(...secretArgValues(value.filter((v): v is string => typeof v === 'string'), SECRET_ARG_PATTERNS));
      } else if (typeof value === 'string' && value !== '' && SECRET_MEMBER_NAME.test(key)) {
        pairs.push({ key, value });
        values.push(value);
      }
      stack.push({ node: value, depth: depth + 1 });
    }
  }
  const unique = [...new Set(values.filter(v => v !== '' && v !== SOURCE_LINE_MASK))];
  unique.sort((a, b) => b.length - a.length);
  return { pairs, values: unique };
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** `text` with every occurrence of `needle` replaced by `replacement`. */
function replaceAll(text: string, needle: string, replacement: string): string {
  return needle === '' ? text : text.split(needle).join(replacement);
}

/** The JSON-escaped spelling of `s`, without its quotes. */
function jsonInner(s: string): string {
  return JSON.stringify(s).slice(1, -1);
}

/**
 * `text` with every credential value of `content`, every value in `extra` and
 * the password of every URL masked. `masked` is true when anything was
 * replaced; `shapes` names what the step can classify.
 */
function maskLine(
  content: string,
  text: string,
  extra: readonly string[],
): { text: string; masked: boolean; shapes: ShapeId[] } {
  const before = text;
  const { pairs, values } = valuesOf(content);

  // The value of its key, at any length: `"KEY": "<v>"` keeps `"KEY": `.
  for (const { key, value } of pairs) {
    if (key === undefined) continue;
    const pattern = new RegExp(
      `(${escapeRegExp(JSON.stringify(key))}\\s*:\\s*)${escapeRegExp(JSON.stringify(value))}`,
      'g',
    );
    text = text.replace(pattern, `$1"${SOURCE_LINE_MASK}"`);
  }

  const all = [...new Set([...extra.filter(v => v !== ''), ...values])].sort((a, b) => b.length - a.length);
  for (const value of all) {
    if (value.length < MIN_JSON_STRING_CHARS) continue;
    // The whole JSON string: `"--token", "<v>"` keeps the flag.
    text = replaceAll(text, JSON.stringify(value), `"${SOURCE_LINE_MASK}"`);
    if (value.length < MIN_FREE_STANDING_CHARS) continue;
    text = replaceAll(text, value, SOURCE_LINE_MASK);
    const escaped = jsonInner(value);
    if (escaped !== value) text = replaceAll(text, escaped, SOURCE_LINE_MASK);
  }

  const url = maskUrlPasswords(text);
  text = url.text;
  return { text, masked: text !== before, shapes: url.masked ? ['connection-string'] : [] };
}

/** One line a detector records: the 1-based line of the file, and why it is dangerous. */
export interface SourceLine {
  n: number | undefined;
  why: string;
}

export interface RecordOptions {
  /**
   * Values the detector itself found and that must not reach the evidence,
   * beyond those the file declares (the password SEM-CRED-001 read out of a
   * URL, wherever else the line repeats it).
   */
  alsoMask?: readonly string[];
  /** Keep each line as written, untrimmed and uncut, as SEM-INST-001 quotes prose. */
  verbatim?: boolean;
}

/**
 * THE step through which a structural detector records a line of a scanned
 * file as evidence.
 *
 * Positive evidence for `lines` of `content`, every line masked as the module
 * comment says, or undefined when any line does not exist (the finding then
 * stays unlocated). When anything was masked, what was masked is attached to
 * the evidence for the report boundary to derive the status from.
 */
export function recordSourceLines(
  content: string,
  lines: readonly SourceLine[],
  options: RecordOptions = {},
): Evidence | undefined {
  const all = linesOf(content);
  const out: PositiveEvidence['lines'] = [];
  let masked = false;
  const shapes = new Set<ShapeId>();
  for (const { n, why } of lines) {
    if (n === undefined || !Number.isInteger(n) || n < 1 || n > all.length) return undefined;
    const raw = options.verbatim ? all[n - 1] : all[n - 1].trim();
    // Masked BEFORE it is cut, so a value across the cut is never half kept.
    const result = maskLine(content, raw, options.alsoMask ?? []);
    if (result.masked) masked = true;
    for (const s of result.shapes) shapes.add(s);
    const text = !options.verbatim && result.text.length > MAX_EVIDENCE_CHARS
      ? `${result.text.slice(0, MAX_EVIDENCE_CHARS)}…`
      : result.text;
    out.push({ n, content: text, why });
  }
  if (out.length === 0) return undefined;
  const evidence: Evidence = { kind: 'positive', lines: out };
  return masked ? attachSourceLineMasking(evidence, { shapes: [...shapes].sort() }) : evidence;
}

/**
 * Positive evidence for one line: `recordSourceLines` for `[{ n: line, why }]`.
 */
export function positiveEvidenceAt(
  content: string,
  line: number | undefined,
  why: string,
  options: RecordOptions = {},
): Evidence | undefined {
  return recordSourceLines(content, [{ n: line, why }], options);
}

/**
 * True when 1-based `line` of `content` holds `needle`: the check that a
 * located line is the line the detector meant before it is cited.
 */
export function lineHolds(content: string, line: number | undefined, needle: string): boolean {
  if (line === undefined || !needle) return false;
  const text = linesOf(content)[line - 1];
  if (text === undefined) return false;
  return text.includes(needle) || text.includes(jsonInner(needle));
}
