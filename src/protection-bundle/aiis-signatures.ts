/**
 * The signature kind of protection bundle: what the loader needs to know to
 * verify one (`AIIS_SIGNATURE_KIND`), and the reading of the verified entries
 * into matchers the scanner runs over file text.
 *
 * The match semantics are those of the reference matcher,
 * `tests/validate/matcher.go` of opena2a-standards/aiis-signatures at
 * `AIIS_PINNED_COMMIT`. A regex there is RE2 syntax; here it is rewritten for
 * the JavaScript engine, and a pattern that cannot be rewritten faithfully
 * refuses the whole bundle, as does any entry this code cannot read.
 */

import * as yaml from 'js-yaml';
import { loadBundleFile, type BundleKind, type VerifiedBundle } from './loader';

/** The commit of aiis-signatures whose docs/bundle.md, verifier and retired id list this code follows. */
export const AIIS_PINNED_COMMIT = 'fbe00f9be200b56ddf8a50fe92bb3ea89f1f855d';

/**
 * `retired-ids.yaml` at `AIIS_PINNED_COMMIT`: AIIS-0001 to AIIS-0032. An id is
 * never reused, so a bundle that carries one of these was built before the id
 * was retired or is wrong. This list is the one bound on a bundle's age the
 * format gives: neither file of a bundle holds a date, and a version does not
 * order two bundles.
 */
export const AIIS_RETIRED_IDS: ReadonlySet<string> = new Set(
  Array.from({ length: 32 }, (_, i) => `AIIS-${String(i + 1).padStart(4, '0')}`),
);

const ID_GRAMMAR = /^AIIS-([A-Z]{3,12})-([A-Z][A-Z0-9]*(?:-[A-Z][A-Z0-9]*)*)-([0-9]{2})$/;

export const AIIS_SIGNATURE_KIND: BundleKind = {
  filePrefix: 'aiis-signatures-',
  knownSchemaVersions: ['0.2'],
  retiredIds: AIIS_RETIRED_IDS,
  pathForId(id: string): string | undefined {
    const m = ID_GRAMMAR.exec(id);
    return m ? `signatures/${m[1].toLowerCase()}/${id}.yaml` : undefined;
  },
};

export type SignatureSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface BundleSignature {
  readonly id: string;
  readonly name: string;
  readonly severity: SignatureSeverity;
  readonly category: 'injection' | 'exposure';
  /** The offset of the first place the signature matches in `text`, or -1. */
  match(text: string): number;
}

export interface SignatureBundle {
  readonly version: string;
  readonly schemaVersion: string;
  readonly sha256: string;
  readonly signatures: readonly BundleSignature[];
}

export type SignatureBundleVerdict =
  | { readonly ok: true; readonly bundle: SignatureBundle }
  | { readonly ok: false; readonly reason: string };

class Unreadable extends Error {}

type Matcher = (text: string) => number;

const MAX_COMPOSITE_DEPTH = 16;
const WHITESPACE = '\\t\\n\\f\\r ';
const JS_SYNTAX_CHARACTERS = '^$\\.*+?()[]{}|/';

/**
 * Rewrites an RE2 pattern for the JavaScript engine (flag `u`), so that it
 * matches the same texts: `\s` is the five ASCII characters it is in RE2, `.`
 * stops at a line feed only, and an escaped punctuation mark is that mark. A
 * construct RE2 does not have (a look-around, a back-reference) or one this
 * rewrite does not carry (a POSIX class, `\p`, `\A`, flags set mid-pattern) is
 * an error.
 */
export function compileRe2(pattern: string, flags: string): RegExp {
  let source = flags ? `(?${flags})${pattern}` : pattern;
  const set = new Set<string>();
  for (let lead = /^\(\?([a-zA-Z]+)\)/.exec(source); lead; lead = /^\(\?([a-zA-Z]+)\)/.exec(source)) {
    for (const flag of lead[1]) {
      if (!'imsU'.includes(flag)) throw new Unreadable(`regex flag ${JSON.stringify(flag)} is not one of i, m, s, U`);
      set.add(flag);
    }
    source = source.slice(lead[0].length);
  }
  const chars = Array.from(source);
  let out = '';
  let inClass = false;
  for (let i = 0; i < chars.length; i++) {
    const c = chars[i];
    if (c === '\\') {
      const e = chars[++i];
      if (e === undefined) throw new Unreadable('regex ends in a backslash');
      if (e === 's') out += inClass ? WHITESPACE : `[${WHITESPACE}]`;
      else if (e === 'S' && !inClass) out += `[^${WHITESPACE}]`;
      else if ('dDwWtnrfv'.includes(e)) out += `\\${e}`;
      else if ((e === 'b' || e === 'B') && !inClass) out += `\\${e}`;
      else if (e === 'x' && chars[i + 1] === '{') {
        const close = chars.indexOf('}', i);
        const hex = chars.slice(i + 2, close === -1 ? i + 2 : close).join('');
        if (!/^[0-9A-Fa-f]{1,6}$/.test(hex)) throw new Unreadable('regex has a \\x{...} escape that is not a code point');
        out += `\\u{${hex}}`;
        i = close;
      } else if (e === 'x' && /^[0-9A-Fa-f]{2}$/.test(chars.slice(i + 1, i + 3).join(''))) {
        out += `\\x${chars[i + 1]}${chars[i + 2]}`;
        i += 2;
      } else if (/^[\x21-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e]$/.test(e)) {
        if (JS_SYNTAX_CHARACTERS.includes(e)) out += `\\${e}`;
        else if (e === '-') out += inClass ? '\\-' : '-';
        else out += e;
      } else {
        throw new Unreadable(`regex escape \\${/^[\x20-\x7e]$/.test(e) ? e : '?'} is not one this scanner reads`);
      }
      continue;
    }
    if (inClass) {
      if (c === ']') { inClass = false; out += ']'; }
      else if (c === '[') {
        if (chars[i + 1] === ':') throw new Unreadable('regex has a POSIX class, which this scanner does not read');
        out += '\\[';
      } else out += c;
      continue;
    }
    if (c === '[') {
      inClass = true;
      out += '[';
      if (chars[i + 1] === '^') { out += '^'; i++; }
      if (chars[i + 1] === ']') { out += '\\]'; i++; }
      if (chars[i + 1] === '[' && chars[i + 2] === ':') throw new Unreadable('regex has a POSIX class, which this scanner does not read');
      continue;
    }
    if (c === '.') { out += set.has('s') ? '.' : '[^\\n]'; continue; }
    if (c === '(' && chars[i + 1] === '?') {
      const rest = chars.slice(i + 2, i + 5).join('');
      if (rest.startsWith(':')) { out += '(?:'; i += 2; continue; }
      const named = /^(P?)<[A-Za-z_]/.exec(rest);
      if (named) { out += '(?<'; i += 2 + named[1].length; continue; }
      throw new Unreadable('regex has a group form the reference matcher does not compile or this scanner does not read');
    }
    out += c;
  }
  if (inClass) throw new Unreadable('regex has a character class that is not closed');
  try {
    return new RegExp(out, `u${set.has('i') ? 'i' : ''}${set.has('m') ? 'm' : ''}${set.has('s') ? 's' : ''}`);
  } catch {
    throw new Unreadable('regex does not compile');
  }
}

const FLAG_BASE = 0x1f3f4;
const TAG_LOW = 0xe0020;
const TAG_HIGH = 0xe007e;
const TAG_TERMINATOR = 0xe007f;
const RGI_FLAG_BODIES = new Set(['gbeng', 'gbsct', 'gbwls']);

/** Counts code points inside any range and reports the offset at which the count reaches `min`. */
function unicodeRangeMatcher(ranges: ReadonlyArray<readonly [number, number]>, min: number, excludeFlags: boolean): Matcher {
  return (text) => {
    let count = 0;
    let offset = 0;
    const points = Array.from(text);
    for (let i = 0; i < points.length; i++) {
      const cp = points[i].codePointAt(0) as number;
      if (excludeFlags && cp === FLAG_BASE) {
        // A well-formed England, Scotland or Wales flag is skipped whole; any
        // other sequence behind the base stays counted.
        let j = i + 1;
        let body = '';
        let width = points[i].length;
        while (j < points.length) {
          const tag = points[j].codePointAt(0) as number;
          if (tag < TAG_LOW || tag > TAG_HIGH) break;
          body += String.fromCharCode(tag - 0xe0000);
          width += points[j].length;
          j++;
        }
        if (j > i + 1 && j < points.length && points[j].codePointAt(0) === TAG_TERMINATOR && RGI_FLAG_BODIES.has(body)) {
          offset += width + points[j].length;
          i = j;
          continue;
        }
      }
      if (ranges.some(([from, to]) => cp >= from && cp <= to)) {
        count++;
        if (count >= min) return offset;
      }
      offset += points[i].length;
    }
    return -1;
  };
}

function isMapping(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function knownKeys(block: Record<string, unknown>, keys: readonly string[], where: string): void {
  for (const key of Object.keys(block)) {
    if (!keys.includes(key) && !key.startsWith('x_')) throw new Unreadable(`${where} has a key this scanner does not read`);
  }
}

function singleCodePoint(value: unknown): number {
  const points = typeof value === 'string' ? Array.from(value) : [];
  if (points.length !== 1) throw new Unreadable('a unicode_range endpoint is not a single code point');
  return points[0].codePointAt(0) as number;
}

function compileMatch(spec: unknown, depth: number): Matcher {
  if (!isMapping(spec)) throw new Unreadable('a match block is not a mapping');
  if (depth > MAX_COMPOSITE_DEPTH) throw new Unreadable('a composite match is nested too deeply');
  switch (spec.type) {
    case 'regex': {
      knownKeys(spec, ['type', 'pattern', 'flags'], 'a regex match');
      if (typeof spec.pattern !== 'string' || spec.pattern === '') throw new Unreadable('a regex match has no pattern');
      if (spec.flags !== undefined && typeof spec.flags !== 'string') throw new Unreadable('regex flags are not a string');
      const re = compileRe2(spec.pattern, spec.flags ?? '');
      return (text) => {
        const found = re.exec(text);
        return found ? found.index : -1;
      };
    }
    case 'substring': {
      knownKeys(spec, ['type', 'contains', 'case_sensitive'], 'a substring match');
      const contains = spec.contains;
      if (!Array.isArray(contains) || contains.length === 0 || !contains.every((n): n is string => typeof n === 'string')) {
        throw new Unreadable('a substring match has no list of strings to look for');
      }
      if (spec.case_sensitive !== undefined && typeof spec.case_sensitive !== 'boolean') throw new Unreadable('case_sensitive is not true or false');
      const caseSensitive = spec.case_sensitive === true;
      const needles = caseSensitive ? contains : contains.map((n) => n.toLowerCase());
      return (text) => {
        const hay = caseSensitive ? text : text.toLowerCase();
        let first = -1;
        for (const needle of needles) {
          const at = hay.indexOf(needle);
          if (at !== -1 && (first === -1 || at < first)) first = at;
        }
        return first;
      };
    }
    case 'unicode_range': {
      knownKeys(spec, ['type', 'ranges', 'min_matches', 'exclude_emoji_tag_flags'], 'a unicode_range match');
      if (!Array.isArray(spec.ranges) || spec.ranges.length === 0) throw new Unreadable('a unicode_range match has no ranges');
      const ranges = spec.ranges.map((range): [number, number] => {
        if (!isMapping(range)) throw new Unreadable('a unicode_range entry is not a mapping');
        knownKeys(range, ['from', 'to'], 'a unicode_range entry');
        const from = singleCodePoint(range.from);
        const to = singleCodePoint(range.to);
        if (from > to) throw new Unreadable('a unicode_range starts above its end');
        return [from, to];
      });
      if (spec.min_matches !== undefined && !Number.isSafeInteger(spec.min_matches)) throw new Unreadable('min_matches is not a whole number');
      if (spec.exclude_emoji_tag_flags !== undefined && typeof spec.exclude_emoji_tag_flags !== 'boolean') {
        throw new Unreadable('exclude_emoji_tag_flags is not true or false');
      }
      const min = typeof spec.min_matches === 'number' && spec.min_matches >= 1 ? spec.min_matches : 1;
      return unicodeRangeMatcher(ranges, min, spec.exclude_emoji_tag_flags === true);
    }
    case 'composite': {
      knownKeys(spec, ['type', 'all_of', 'any_of'], 'a composite match');
      const list = (value: unknown): Matcher[] => {
        if (value === undefined) return [];
        if (!Array.isArray(value)) throw new Unreadable('all_of or any_of is not a list');
        return value.map((sub) => compileMatch(sub, depth + 1));
      };
      const allOf = list(spec.all_of);
      const anyOf = list(spec.any_of);
      if (allOf.length === 0 && anyOf.length === 0) throw new Unreadable('a composite match has neither all_of nor any_of');
      return (text) => {
        let first = -1;
        for (const sub of allOf) {
          const at = sub(text);
          if (at === -1) return -1;
          if (first === -1 || at < first) first = at;
        }
        if (anyOf.length === 0) return first;
        let any = -1;
        for (const sub of anyOf) {
          const at = sub(text);
          if (at !== -1 && (any === -1 || at < any)) any = at;
        }
        if (any === -1) return -1;
        return first === -1 || any < first ? any : first;
      };
    }
    default:
      throw new Unreadable('a match block has a type this scanner does not read');
  }
}

/** Reads the verified entries into signatures. One entry that cannot be read refuses the bundle. */
export function readSignatures(bundle: VerifiedBundle): SignatureBundleVerdict {
  const signatures: BundleSignature[] = [];
  for (const member of bundle.members) {
    try {
      const doc = yaml.load(member.data.toString('utf8'), { schema: yaml.CORE_SCHEMA });
      if (!isMapping(doc)) throw new Unreadable('it is not a mapping');
      const { name, severity, category } = doc;
      if (typeof name !== 'string' || name === '') throw new Unreadable('it has no name');
      if (severity !== 'critical' && severity !== 'high' && severity !== 'medium' && severity !== 'low') {
        throw new Unreadable('its severity is not critical, high, medium or low');
      }
      if (category !== 'injection' && category !== 'exposure') throw new Unreadable('its category is not injection or exposure');
      signatures.push({
        id: member.id,
        // One printable line: a name is printed in every report.
        name: name.replace(/[^\x20-\x7e]/g, '?').slice(0, 200),
        severity,
        category,
        match: compileMatch(doc.match, 0),
      });
    } catch (err) {
      const why = err instanceof Unreadable ? err.message : 'it is not a YAML document';
      return { ok: false, reason: `bundle: ${member.path} cannot be read by this scanner: ${why}` };
    }
  }
  return { ok: true, bundle: { version: bundle.version, schemaVersion: bundle.schemaVersion, sha256: bundle.sha256, signatures } };
}

/** Reads, verifies and compiles a signature bundle from a local file. Refused whole or usable whole. */
export function loadSignatureBundle(bundlePath: string): SignatureBundleVerdict {
  const verdict = loadBundleFile(bundlePath, AIIS_SIGNATURE_KIND);
  return verdict.ok ? readSignatures(verdict.bundle) : verdict;
}

/** The one line a run prints when it used no part of the bundle it was given. */
export function bundleRefusalLine(displayPath: string, reason: string): string {
  return `Protection bundle refused: ${displayPath}: ${reason}. No signature from it was used, the scan ran as it does with no bundle, and the refusal does not change the exit code.`;
}

/** The one line a run prints when it used a bundle. */
export function bundleUsedLine(summary: ProtectionBundleSummary): string {
  const unread = summary.filesNotRead.length;
  return `Protection bundle ${summary.version}: ${summary.signaturesUsed} of ${summary.signatures} signatures matched against ${summary.filesRead} ${summary.filesRead === 1 ? 'file' : 'files'}`
    + (summary.signaturesNotUsed.length > 0 ? `; ${summary.signaturesNotUsed.length} exposure signatures describe a host's responses and are not matched against files` : '')
    + (unread > 0 ? `; ${unread} ${unread === 1 ? 'file was' : 'files were'} not read for it` : '')
    + '.';
}

/** What a scan did with a bundle, carried on the scan result and in the json and sarif documents. */
export interface ProtectionBundleSummary {
  readonly status: 'used';
  readonly version: string;
  readonly schemaVersion: string;
  readonly sha256: string;
  readonly signatures: number;
  readonly signaturesUsed: number;
  readonly signaturesNotUsed: ReadonlyArray<{ readonly id: string; readonly reason: string }>;
  readonly filesRead: number;
  readonly filesNotRead: ReadonlyArray<{ readonly file: string; readonly reason: string }>;
}

export interface ProtectionBundleRefusal {
  readonly status: 'refused';
  readonly reason: string;
  readonly exitCodeChanged: false;
}
