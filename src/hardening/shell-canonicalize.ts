/**
 * Shell canonicalization: writing a shell text the way the shell would run it.
 *
 * ## What this exists for
 *
 * The shell does not run a command line as it is written. It removes quotes,
 * expands parameters and splits fields before it looks up the command, so one
 * command has many spellings:
 *
 *     curl -s URL | sh
 *     c=cu; ${c}rl${IFS}-s${IFS}URL|sh
 *     'cu'"rl" -s URL | s\h
 *     a=cu; b=rl; cmd="$a$b -s URL"; $cmd | sh
 *
 * `canonicalizeShell` does those steps on the text and returns one spelling
 * for all of them: every word bare, one space between words, operators
 * spaced, a word that holds whitespace or a shell metacharacter in single
 * quotes. A reader of commands can then read the first line above in each of
 * the other three.
 *
 * ## What it is not
 *
 * It does no detection. It decides nothing about what is reported, and it is
 * meant to be read IN ADDITION to the source text, never in place of it: a
 * rule that matched the source still matches the source. For the same reason
 * the steps are generous. A wrong reassembly costs nothing (a word no rule
 * names matches no rule), so a name the text never assigns is treated the way
 * the shell treats an unset name when it is glued to other letters, and every
 * `NAME=value` in command position is remembered whether or not the shell
 * would have kept it past that command.
 *
 * Nothing of the source is left out of the result except quoting syntax, line
 * continuations, runs of blanks, the `echo` or `printf` around a substituted
 * literal and the unset names described at `settle`. A comment is kept as
 * written.
 *
 * ## What it resolves
 *
 * - quote removal: `'..'`, `".."`, `\c`, `$'..'` with its escapes, `$".."`,
 *   and a backslash-newline that joins two lines;
 * - `$IFS` in every form (`$IFS`, `${IFS}`, `${IFS%??}`, `${IFS:0:1}`, and the
 *   `$IFS$9` idiom): a field break outside quotes, a space inside them;
 * - variables: `NAME=value` and `NAME+=value`, also after `export`, `local`,
 *   `declare`, `typeset` and `readonly`; `$NAME`, `${NAME}`, the default forms
 *   (`:-`, `:=`, `:+`, `:?` and their colon-less forms), substring, case,
 *   replace and prefix/suffix removal, `${#NAME}` and `${!NAME}`; an unquoted
 *   expansion is split into fields on the current `IFS`;
 * - command substitution, `$(..)` and backticks: the inside is canonicalized
 *   and kept as `$(..)`; `$(echo word)` and `$(printf word)` become `word`;
 * - the string handed to `eval` or to `sh -c` (and the other shells) is
 *   canonicalized as shell text of its own.
 *
 * The text is read once, top to bottom, with no control flow: a later
 * assignment replaces an earlier one, on any line.
 *
 * ## Bounds
 *
 * The read is linear in the source. Expansion is not (`a=$a$a` doubles), so
 * the characters expansions may add are capped at `MAX_EXPANDED_CHARS` and
 * nesting at `MAX_NESTING`. Past either bound an expansion is kept as written
 * and `haltedAtBound` is set, so a caller can say the result is partial.
 */

/** Characters that all expansions of one text may add together. */
export const MAX_EXPANDED_CHARS = 1 << 20;
/** Depth of `$(..)`, `${..:-..}` and `eval`/`sh -c` nesting that is followed. */
export const MAX_NESTING = 16;

export interface ShellCanonicalization {
  /** The canonical spelling of the source. */
  text: string;
  /** True when `text` differs from the source. */
  changed: boolean;
  /**
   * Expansions the text gives no value for, as written (`$HOME`, `${x}`,
   * `$1`), in order of first use. Each was either kept as written or, where
   * `settle` says so, taken as empty.
   */
  unresolved: string[];
  /** True when a bound was reached and some expansion was kept as written. */
  haltedAtBound: boolean;
}

type Atom =
  /** Text. `q`: it came from quotes or an escape and is never split. */
  | { k: 'text'; s: string; q: boolean }
  /** A field break. `ifs`: it came from an expansion of IFS itself. */
  | { k: 'break'; ifs: boolean }
  /** Kept as written: `$(..)`, `$((..))`, `$?`, an expansion not evaluated. */
  | { k: 'raw'; s: string }
  /** A parameter the text gives no value for. */
  | { k: 'unset'; s: string; positional: boolean };

type Segment = { text: string } | { verbatim: string };

const DECLARATION_COMMANDS = new Set(['export', 'local', 'declare', 'typeset', 'readonly']);
const SHELL_COMMANDS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh', 'ash', 'busybox']);
const DEFAULT_IFS = ' \t\n';
const NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const NAME_START_RE = /[A-Za-z_]/;
const NAME_CHAR_RE = /[A-Za-z0-9_]/;
const ALNUM_RE = /[A-Za-z0-9]/;
const BARE_RE = /^[^\s'"\\$`|&;<>()]+$/;
const WORD_END = new Set([' ', '\t', '\r', '\n', ';', '|', '&', '<', '>', '(', ')']);
const SUBSTITUTED_LITERAL_RE = /^(?:echo(?: -n)?|printf(?: %s)?) ([A-Za-z0-9_.\/:@%+=,-]+)$/;

function pushText(atoms: Atom[], s: string, q: boolean): void {
  const last = atoms[atoms.length - 1];
  if (last !== undefined && last.k === 'text' && last.q === q) last.s += s;
  else atoms.push({ k: 'text', s, q });
}

/** The value as one string, or null when part of it is not text. */
function flatten(atoms: Atom[]): string | null {
  let s = '';
  for (const a of atoms) {
    if (a.k !== 'text') return null;
    s += a.s;
  }
  return s;
}

/**
 * One field's atoms as segments, with the unset parameters decided.
 *
 * The shell expands an unset parameter to nothing. The text cannot say which
 * names the environment sets, so a name it never assigns is kept as written
 * (`$HOME/.ssh` stays `$HOME/.ssh`) except where it is glued to a letter or a
 * digit of the same word (`cu${u}rl`), where it is taken as empty. `$1`..`$9`,
 * `$@` and `$*` are taken as empty whenever the word holds anything else.
 */
function settle(atoms: Atom[]): Segment[] {
  const merged: Array<Segment | { unset: string; positional: boolean }> = [];
  for (const a of atoms) {
    if (a.k === 'break') continue;
    if (a.k === 'text') {
      const last = merged[merged.length - 1];
      if (last !== undefined && 'text' in last) last.text += a.s;
      else merged.push({ text: a.s });
    } else if (a.k === 'raw') {
      merged.push({ verbatim: a.s });
    } else {
      merged.push({ unset: a.s, positional: a.positional });
    }
  }
  const out: Segment[] = [];
  for (let n = 0; n < merged.length; n++) {
    const m = merged[n];
    if (!('unset' in m)) {
      const last = out[out.length - 1];
      if ('text' in m && last !== undefined && 'text' in last) last.text += m.text;
      else out.push('text' in m ? { text: m.text } : m);
      continue;
    }
    if (m.positional) {
      if (merged.length > 1) continue;
    } else {
      const before = merged[n - 1];
      const after = merged[n + 1];
      const gluedBefore = before !== undefined && 'text' in before && ALNUM_RE.test(before.text.slice(-1));
      const gluedAfter = after !== undefined && 'text' in after && ALNUM_RE.test(after.text.slice(0, 1));
      if (gluedBefore || gluedAfter) continue;
    }
    out.push({ verbatim: m.unset });
  }
  return out;
}

function quote(text: string): string {
  return "'" + text.replace(/'/g, "'\\''") + "'";
}

function renderSegments(segments: Segment[]): string {
  let s = '';
  for (let n = 0; n < segments.length; n++) {
    const seg = segments[n];
    if ('verbatim' in seg) s += seg.verbatim;
    else if (BARE_RE.test(seg.text) && !(n === 0 && seg.text.startsWith('#'))) s += seg.text;
    else if (seg.text !== '' || segments.length === 1) s += quote(seg.text);
  }
  return s;
}

function splitFields(atoms: Atom[]): Atom[][] {
  const fields: Atom[][] = [];
  let current: Atom[] = [];
  for (const a of atoms) {
    if (a.k === 'break') {
      if (current.length > 0) fields.push(current);
      current = [];
    } else {
      current.push(a);
    }
  }
  if (current.length > 0) fields.push(current);
  return fields;
}

/**
 * `${NAME#pattern}`, `##`, `%` and `%%` on `value`, for a pattern of literal
 * characters with at most one `*`. Null for any other pattern. Done with
 * string searches only, so the pattern, which the scanned text wrote, is never
 * run as a regular expression.
 */
function removeAffix(value: string, pattern: string, suffix: boolean, longest: boolean): string | null {
  if (/[?[\\$`'"]/.test(pattern)) return null;
  const star = pattern.indexOf('*');
  if (star === -1) {
    if (pattern === '') return value;
    if (suffix) return value.endsWith(pattern) ? value.slice(0, value.length - pattern.length) : value;
    return value.startsWith(pattern) ? value.slice(pattern.length) : value;
  }
  if (pattern.indexOf('*', star + 1) !== -1) return null;
  const head = pattern.slice(0, star);
  const end = pattern.slice(star + 1);
  if (value.length < head.length + end.length) return value;
  if (!suffix) {
    // The prefix is `head`, anything, `end`: cut after the first or the last `end`.
    if (!value.startsWith(head)) return value;
    const at = longest ? value.lastIndexOf(end) : value.indexOf(end, head.length);
    return at < head.length ? value : value.slice(at + end.length);
  }
  // The suffix is `head`, anything, `end`: cut at the last or the first `head`.
  if (!value.endsWith(end)) return value;
  const limit = value.length - end.length - head.length;
  const at = longest ? value.indexOf(head) : value.lastIndexOf(head, limit);
  return at === -1 || at > limit ? value : value.slice(0, at);
}

class Canonicalizer {
  private src = '';
  private i = 0;
  private depth = 0;
  private expanded = 0;
  private readonly vars = new Map<string, Atom[]>();
  readonly unresolved: string[] = [];
  private readonly unresolvedSeen = new Set<string>();
  halted = false;

  run(source: string): string {
    this.src = source;
    this.i = 0;
    return this.script(false);
  }

  /** Canonicalizes `text` as a shell text of its own, with the variables seen so far. */
  private nested(text: string): string | null {
    if (this.depth >= MAX_NESTING) {
      this.halted = true;
      return null;
    }
    const src = this.src;
    const i = this.i;
    this.src = text;
    this.i = 0;
    this.depth++;
    const out = this.script(false);
    this.depth--;
    this.src = src;
    this.i = i;
    return out;
  }

  private noteUnresolved(raw: string): void {
    if (this.unresolvedSeen.has(raw)) return;
    this.unresolvedSeen.add(raw);
    this.unresolved.push(raw);
  }

  /** False when the expansion budget is spent. */
  private spend(chars: number): boolean {
    if (this.expanded + chars > MAX_EXPANDED_CHARS) {
      this.halted = true;
      return false;
    }
    this.expanded += chars;
    return true;
  }

  private ifsChars(): string {
    const set = this.vars.get('IFS');
    if (set === undefined) return DEFAULT_IFS;
    return flatten(set) ?? DEFAULT_IFS;
  }

  /** Adds an expanded string: whole inside quotes, split on IFS outside them. */
  private pushExpanded(atoms: Atom[], s: string, quoted: boolean): void {
    if (quoted) {
      pushText(atoms, s, true);
      return;
    }
    const ifs = this.ifsChars();
    let start = 0;
    for (let n = 0; n <= s.length; n++) {
      if (n < s.length && !ifs.includes(s[n])) continue;
      if (n > start) atoms.push({ k: 'text', s: s.slice(start, n), q: false });
      if (n < s.length) atoms.push({ k: 'break', ifs: false });
      start = n + 1;
    }
  }

  private pushValue(atoms: Atom[], value: Atom[], quoted: boolean, raw: string): void {
    let size = 0;
    for (const a of value) if (a.k !== 'break') size += a.s.length;
    if (!this.spend(size)) {
      atoms.push({ k: 'raw', s: raw });
      return;
    }
    for (const a of value) {
      if (a.k === 'text') {
        this.pushExpanded(atoms, a.s, quoted);
      } else {
        atoms.push({ ...a });
      }
    }
  }

  private pushIfs(atoms: Atom[], quoted: boolean): void {
    if (quoted) pushText(atoms, ' ', true);
    else atoms.push({ k: 'break', ifs: true });
  }

  private pushUnset(atoms: Atom[], raw: string, positional: boolean): void {
    this.noteUnresolved(raw);
    const last = atoms[atoms.length - 1];
    // `$IFS$9`: the unset positional only ends the name IFS.
    if (positional && last !== undefined && last.k === 'break' && last.ifs) return;
    atoms.push({ k: 'unset', s: raw, positional });
  }

  private lookup(atoms: Atom[], name: string, quoted: boolean, raw: string): void {
    const value = this.vars.get(name);
    if (name === 'IFS') this.pushIfs(atoms, quoted);
    else if (value !== undefined) this.pushValue(atoms, value, quoted, raw);
    else this.pushUnset(atoms, raw, false);
  }

  /** Index of the `}` that closes a `${` whose body starts at `from`. */
  private braceEnd(from: number): number {
    const s = this.src;
    let depth = 1;
    for (let n = from; n < s.length; n++) {
      const c = s[n];
      if (c === '\\') n++;
      else if (c === "'") {
        const end = s.indexOf("'", n + 1);
        if (end === -1) return s.length;
        n = end;
      } else if (c === '{' && s[n - 1] === '$') depth++;
      else if (c === '}' && --depth === 0) return n;
    }
    return s.length;
  }

  /** `${...}`, with `this.i` on the `$`. */
  private braced(atoms: Atom[], quoted: boolean): void {
    const s = this.src;
    const start = this.i;
    const end = this.braceEnd(start + 2);
    const raw = s.slice(start, Math.min(end + 1, s.length));
    const keepRaw = (): void => {
      atoms.push({ k: 'raw', s: raw });
      this.noteUnresolved(raw);
      this.i = Math.min(end + 1, s.length);
    };

    let p = start + 2;
    let prefix = '';
    if ((s[p] === '#' || s[p] === '!') && p + 1 < end && NAME_START_RE.test(s[p + 1])) prefix = s[p++];
    let nameEnd = p;
    if (p < end && NAME_START_RE.test(s[p])) {
      while (nameEnd < end && NAME_CHAR_RE.test(s[nameEnd])) nameEnd++;
    } else if (p < end && /[0-9@*]/.test(s[p])) {
      nameEnd = p + 1;
    }
    const name = s.slice(p, nameEnd);
    if (name === '') return keepRaw();
    const positional = !NAME_RE.test(name);
    if (positional && (name === '0' || nameEnd !== end || prefix !== '')) return keepRaw();
    if (positional) {
      this.pushUnset(atoms, raw, true);
      this.i = end + 1;
      return;
    }

    const isIfs = name === 'IFS' && !this.vars.has('IFS');
    const value = this.vars.get(name);
    const flat = value === undefined ? null : flatten(value);
    const rest = s.slice(nameEnd, end);

    if (prefix === '!') {
      if (rest !== '' || flat === null || !NAME_RE.test(flat)) return keepRaw();
      this.lookup(atoms, flat, quoted, raw);
      this.i = end + 1;
      return;
    }
    if (prefix === '#') {
      if (rest !== '' || flat === null) return keepRaw();
      pushText(atoms, String(flat.length), quoted);
      this.i = end + 1;
      return;
    }
    if (rest === '') {
      this.lookup(atoms, name, quoted, raw);
      this.i = end + 1;
      return;
    }

    // ${NAME:-word} ${NAME-word} ${NAME:=word} ${NAME=word} ${NAME:+word} ${NAME+word} ${NAME:?word} ${NAME?word}
    const colon = rest[0] === ':' && '-=+?'.includes(rest[1] ?? '');
    const op = colon ? rest[1] : rest[0];
    if (colon || '-=+?'.includes(op)) {
      const isSet = isIfs || (value !== undefined && !(colon && flat === ''));
      const useWord = op === '+' ? isSet : !isSet;
      if (this.depth >= MAX_NESTING) {
        this.halted = true;
        return keepRaw();
      }
      this.i = nameEnd + (colon ? 2 : 1);
      this.depth++;
      const word = this.atomsUntil('brace', quoted, false).atoms;
      this.depth--;
      if (this.src[this.i] === '}') this.i++;
      if (!useWord) {
        this.lookup(atoms, name, quoted, raw);
      } else if (op !== '?') {
        if (op === '=') this.vars.set(name, word.filter((a) => a.k !== 'break'));
        for (const a of word) atoms.push(a);
      }
      return;
    }

    // Any other operation on IFS still yields IFS characters.
    if (isIfs || name === 'IFS') {
      this.pushIfs(atoms, quoted);
      this.i = end + 1;
      return;
    }
    if (value === undefined) {
      // An operation on an unset name yields nothing, as the name itself does.
      this.pushUnset(atoms, raw, false);
      this.i = end + 1;
      return;
    }
    if (flat === null) return keepRaw();

    let result: string | null = null;
    const substring = /^:\s*(-?\d+)\s*(?::\s*(-?\d+)\s*)?$/.exec(rest);
    if (substring !== null) {
      let from = Number(substring[1]);
      if (from < 0) from = Math.max(0, flat.length + from);
      let to = flat.length;
      if (substring[2] !== undefined) {
        const len = Number(substring[2]);
        to = len < 0 ? flat.length + len : from + len;
      }
      result = flat.slice(from, Math.max(from, to));
    } else if (rest === '^^') result = flat.toUpperCase();
    else if (rest === ',,') result = flat.toLowerCase();
    else if (rest === '^') result = flat.slice(0, 1).toUpperCase() + flat.slice(1);
    else if (rest === ',') result = flat.slice(0, 1).toLowerCase() + flat.slice(1);
    else if (rest[0] === '/') {
      const all = rest[1] === '/';
      const body = rest.slice(all ? 2 : 1);
      const cut = body.indexOf('/');
      const pattern = cut === -1 ? body : body.slice(0, cut);
      const replacement = cut === -1 ? '' : body.slice(cut + 1);
      if (pattern !== '' && !/[*?[\\$`'"]/.test(pattern) && !/[\\$`'"]/.test(replacement)) {
        // Every match may grow the value by the replacement: bound it before building it.
        const most = flat.length + Math.ceil(flat.length / pattern.length) * replacement.length;
        if (most > MAX_EXPANDED_CHARS) {
          this.halted = true;
          return keepRaw();
        }
        result = all ? flat.split(pattern).join(replacement) : flat.replace(pattern, () => replacement);
      }
    } else if (rest[0] === '#' || rest[0] === '%') {
      const longest = rest[1] === rest[0];
      result = removeAffix(flat, rest.slice(longest ? 2 : 1), rest[0] === '%', longest);
    }
    if (result === null) return keepRaw();
    if (this.spend(result.length)) this.pushExpanded(atoms, result, quoted);
    else atoms.push({ k: 'raw', s: raw });
    this.i = end + 1;
  }

  /** `$'...'`, with `this.i` just past the opening quote. */
  private ansiC(): string {
    const s = this.src;
    let out = '';
    while (this.i < s.length && s[this.i] !== "'") {
      const c = s[this.i++];
      if (c !== '\\' || this.i >= s.length) {
        out += c;
        continue;
      }
      const e = s[this.i++];
      const simple: Record<string, string> = { n: '\n', t: '\t', r: '\r', a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', v: '\v' };
      if (e in simple) out += simple[e];
      else if (e === 'x' || e === 'u' || e === 'U') {
        const max = e === 'x' ? 2 : e === 'u' ? 4 : 8;
        let hex = '';
        while (hex.length < max && /[0-9A-Fa-f]/.test(s[this.i] ?? '')) hex += s[this.i++];
        const code = hex === '' ? -1 : parseInt(hex, 16);
        out += code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : '\\' + e + hex;
      } else if (/[0-7]/.test(e)) {
        let oct = e;
        while (oct.length < 3 && /[0-7]/.test(s[this.i] ?? '')) oct += s[this.i++];
        out += String.fromCharCode(parseInt(oct, 8) & 0xff);
      } else if (e === 'c' && this.i < s.length) {
        out += String.fromCharCode(s.charCodeAt(this.i++) & 0x1f);
      } else {
        out += e; // \\ \' \" \? and any other escaped character
      }
    }
    this.i++;
    return out;
  }

  /** A command substitution whose inside is `inner`, already canonical. */
  private pushSubstitution(atoms: Atom[], inner: string, quoted: boolean): void {
    const literal = SUBSTITUTED_LITERAL_RE.exec(inner);
    if (literal !== null) pushText(atoms, literal[1], quoted);
    else atoms.push({ k: 'raw', s: '$(' + inner + ')' });
  }

  /** An expansion, with `this.i` on the `$`. `inQuotes`: inside `".."`. */
  private dollar(atoms: Atom[], quoted: boolean, inQuotes: boolean): void {
    const s = this.src;
    const next = s[this.i + 1];
    if (next === "'" && !inQuotes) {
      this.i += 2;
      pushText(atoms, this.ansiC(), true);
    } else if (next === '"' && !inQuotes) {
      this.i += 2;
      for (const a of this.atomsUntil('dq', true, false).atoms) atoms.push(a);
      this.i++;
    } else if (next === '(' && s[this.i + 2] === '(') {
      let depth = 0;
      let n = this.i + 1;
      for (; n < s.length; n++) {
        if (s[n] === '(') depth++;
        else if (s[n] === ')' && --depth === 0) break;
      }
      atoms.push({ k: 'raw', s: s.slice(this.i, n + 1) });
      this.i = n + 1;
    } else if (next === '(') {
      if (this.depth >= MAX_NESTING) {
        this.halted = true;
        pushText(atoms, '$', true);
        this.i++;
        return;
      }
      this.i += 2;
      this.depth++;
      const inner = this.script(true);
      this.depth--;
      if (s[this.i] === ')') this.i++;
      this.pushSubstitution(atoms, inner, quoted);
    } else if (next === '{') {
      this.braced(atoms, quoted);
    } else if (next !== undefined && NAME_START_RE.test(next)) {
      let n = this.i + 1;
      while (n < s.length && NAME_CHAR_RE.test(s[n])) n++;
      const raw = s.slice(this.i, n);
      this.i = n;
      this.lookup(atoms, raw.slice(1), quoted, raw);
    } else if (next !== undefined && /[1-9@*]/.test(next)) {
      this.i += 2;
      this.pushUnset(atoms, '$' + next, true);
    } else if (next !== undefined && '0#?$!-'.includes(next)) {
      this.i += 2;
      atoms.push({ k: 'raw', s: '$' + next });
    } else {
      this.i++;
      pushText(atoms, '$', true);
    }
  }

  /** A backtick substitution, with `this.i` on the opening backtick. */
  private backtick(atoms: Atom[], quoted: boolean): void {
    const s = this.src;
    let inner = '';
    let n = this.i + 1;
    for (; n < s.length && s[n] !== '`'; n++) {
      if (s[n] === '\\' && (s[n + 1] === '`' || s[n + 1] === '\\' || s[n + 1] === '$')) n++;
      inner += s[n];
    }
    this.i = Math.min(n + 1, s.length);
    const canonical = this.nested(inner);
    this.pushSubstitution(atoms, canonical ?? inner, quoted);
  }

  /**
   * Reads atoms up to the end of a word (`word`), the closing `"` (`dq`) or
   * the closing `}` of a `${..}` operand (`brace`). The closing character is
   * left unread.
   */
  private atomsUntil(
    stop: 'word' | 'dq' | 'brace',
    quoted: boolean,
    allowAssign: boolean
  ): { atoms: Atom[]; assign?: { name: string; append: boolean } } {
    const s = this.src;
    const atoms: Atom[] = [];
    let assign: { name: string; append: boolean } | undefined;
    let noSplit = quoted;
    while (this.i < s.length) {
      const c = s[this.i];
      if (stop === 'dq') {
        if (c === '"') break;
        if (c === '\\' && this.i + 1 < s.length && '$`"\\\n'.includes(s[this.i + 1])) {
          if (s[this.i + 1] !== '\n') pushText(atoms, s[this.i + 1], true);
          this.i += 2;
        } else if (c === '$') this.dollar(atoms, true, true);
        else if (c === '`') this.backtick(atoms, true);
        else {
          pushText(atoms, c, true);
          this.i++;
        }
        continue;
      }
      if (stop === 'word' && WORD_END.has(c)) break;
      if (stop === 'brace' && c === '}') break;
      if (c === '\\') {
        if (this.i + 1 >= s.length) pushText(atoms, '\\', true);
        else if (s[this.i + 1] !== '\n') pushText(atoms, s[this.i + 1], true);
        this.i += 2;
      } else if (c === "'") {
        const end = s.indexOf("'", this.i + 1);
        const close = end === -1 ? s.length : end;
        pushText(atoms, s.slice(this.i + 1, close), true);
        this.i = close + 1;
      } else if (c === '"') {
        this.i++;
        const inner = this.atomsUntil('dq', true, false).atoms;
        if (inner.length === 0) pushText(atoms, '', true);
        for (const a of inner) atoms.push(a);
        this.i++;
      } else if (c === '$') {
        this.dollar(atoms, noSplit, false);
      } else if (c === '`') {
        this.backtick(atoms, noSplit);
      } else if (c === '=' && allowAssign && assign === undefined && atoms.length === 1) {
        const first = atoms[0];
        const head = first.k === 'text' && !first.q ? first.s : '';
        const append = head.endsWith('+');
        const name = append ? head.slice(0, -1) : head;
        if (NAME_RE.test(name)) {
          assign = { name, append };
          atoms.length = 0;
          noSplit = true;
        } else {
          pushText(atoms, c, false);
        }
        this.i++;
      } else {
        pushText(atoms, c, false);
        this.i++;
      }
    }
    return { atoms, assign };
  }

  /**
   * Reads commands to the end of the text, or, with `closing`, to the `)`
   * that ends a `$(`. Returns their canonical spelling.
   */
  private script(closing: boolean): string {
    const s = this.src;
    // The output is collected in pieces; `tail` is its last few characters,
    // which is all the spacing decisions below need to look at.
    const pieces: string[] = [];
    let tail = '';
    const write = (piece: string): void => {
      pieces.push(piece);
      tail = (tail + piece).slice(-12);
    };
    const midLine = (): boolean => tail !== '' && !tail.endsWith('\n');
    const put = (token: string, glue = false): void => {
      if (midLine() && !glue) write(' ');
      write(token);
    };
    let state: 'start' | 'declaration' | 'arguments' = 'start';
    let command = '';
    let previous = '';
    let parens = 0;
    let duplication = false; // the last token was a redirect ending in `&`
    const endCommand = (): void => {
      state = 'start';
      command = '';
      previous = '';
    };

    while (this.i < s.length) {
      const c = s[this.i];
      if (c === ' ' || c === '\t' || c === '\r') {
        this.i++;
        continue;
      }
      if (c === '\\' && s[this.i + 1] === '\n') {
        this.i += 2;
        continue;
      }
      const wasDuplication = duplication;
      duplication = false;
      if (c === '\n') {
        write('\n');
        this.i++;
        endCommand();
      } else if (c === '#') {
        const end = s.indexOf('\n', this.i);
        const stop = end === -1 ? s.length : end;
        put(s.slice(this.i, stop));
        this.i = stop;
      } else if (c === ')') {
        if (closing && parens === 0) break;
        parens--;
        put(')');
        this.i++;
        endCommand();
      } else if (c === '(') {
        parens++;
        put('(');
        this.i++;
        endCommand();
      } else if (c === ';') {
        const op = s[this.i + 1] === ';' ? ';;' : ';';
        put(op, midLine());
        this.i += op.length;
        endCommand();
      } else if (c === '|') {
        const op = s[this.i + 1] === '|' ? '||' : s[this.i + 1] === '&' ? '|&' : '|';
        put(op);
        this.i += op.length;
        endCommand();
      } else if (c === '&' && s[this.i + 1] !== '>') {
        const op = s[this.i + 1] === '&' ? '&&' : '&';
        put(op);
        this.i += op.length;
        endCommand();
      } else if (c === '&' || c === '<' || c === '>') {
        let n = this.i + 1;
        while (n < s.length && n - this.i < 3 && '<>&|-'.includes(s[n])) {
          // `<&-` closes a descriptor; a `-` after anything else begins the target.
          if (s[n] === '-' && !(s[n - 1] === '<' && s[n - 2] === '<')) break;
          n++;
        }
        const op = s.slice(this.i, n);
        this.i = n;
        if ((op === '<' || op === '>') && s[n] === '(') {
          parens++;
          put(op + '(');
          this.i++;
          endCommand();
        } else {
          // A descriptor number written against the operator stays against it.
          put(op, /(^|[ \n])\d+$/.test(tail) && /\d/.test(s[n - op.length - 1] ?? ''));
          duplication = op.endsWith('&');
        }
      } else {
        const { atoms, assign } = this.atomsUntil('word', false, state !== 'arguments');
        if (assign !== undefined) {
          const value = atoms.filter((a) => a.k !== 'break');
          const settled = settle(value);
          const kept: Atom[] = settled.map((seg) =>
            // A value is a plain string: how it was quoted where it was assigned does not
            // protect it from field splitting where it is used.
            'text' in seg ? { k: 'text', s: seg.text, q: false } : { k: 'raw', s: seg.verbatim }
          );
          const earlier = assign.append ? this.vars.get(assign.name) ?? [] : [];
          this.vars.set(assign.name, [...earlier, ...kept]);
          put(assign.name + (assign.append ? '+=' : '=') + (settled.length === 0 ? '' : renderSegments(settled)));
          continue;
        }
        let first = true;
        for (const field of splitFields(atoms)) {
          const segments = settle(field);
          if (segments.length === 0) continue;
          let rendered = renderSegments(segments);
          const text = segments.length === 1 && 'text' in segments[0] ? segments[0].text : null;
          const base = command.slice(command.lastIndexOf('/') + 1);
          const isScript = base === 'eval' || (SHELL_COMMANDS.has(base) && previous === '-c');
          if (isScript && text !== null && !BARE_RE.test(text)) {
            const inner = this.nested(text);
            // Quoting grows the text at every level of nesting, so it is paid for.
            const requoted = inner === null ? null : quote(inner);
            if (requoted !== null && this.spend(requoted.length)) rendered = requoted;
          }
          put(rendered, first && wasDuplication && /^(\d+|-)$/.test(rendered));
          first = false;
          if (state === 'start') {
            command = text ?? rendered;
            state = DECLARATION_COMMANDS.has(command) ? 'declaration' : 'arguments';
          }
          previous = rendered;
        }
      }
    }
    return pieces.join('');
  }
}

/**
 * The canonical spelling of a shell text: quotes removed, `$IFS` and the
 * variables the text assigns expanded, words separated by one space.
 */
export function canonicalizeShell(source: string): ShellCanonicalization {
  const canonicalizer = new Canonicalizer();
  const text = canonicalizer.run(source);
  return {
    text,
    changed: text !== source,
    unresolved: canonicalizer.unresolved,
    haltedAtBound: canonicalizer.halted,
  };
}
