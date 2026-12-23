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
 * would have kept it past that command. Command position is wherever a
 * command may begin: at the start of a line, after an operator, after a
 * reserved word (`{`, `then`, `do`, `else`, `if`, `while`, `!` and the others),
 * after a command that runs the next one (`env`, `sudo`, `command`, `exec`,
 * `nohup`, `time`) and after a redirect written before the command.
 *
 * Nothing of the source is left out of the result except quoting syntax, line
 * continuations, runs of blanks, the `echo` or `printf` of a substitution
 * whose output is worked out, the escapes of an `echo` or a `printf` that are
 * written resolved, and the unset names described at `settle`. A comment is
 * kept as written.
 *
 * ## What it resolves
 *
 * - quote removal: `'..'`, `".."`, `\c`, `$'..'` with its escapes, `$".."`,
 *   and a backslash-newline that joins two lines;
 * - `$IFS` in every form (`$IFS`, `${IFS}`, `${IFS%??}`, `${IFS:0:1}`, and the
 *   `$IFS$9` idiom): a field break outside quotes, a space inside them;
 * - variables: `NAME=value` and `NAME+=value`, also after `export`, `local`,
 *   `declare`, `typeset` and `readonly`, and the first word of the list of
 *   `for NAME in`; `$NAME`, `${NAME}`, the default forms
 *   (`:-`, `:=`, `:+`, `:?` and their colon-less forms), substring, case,
 *   replace and prefix/suffix removal, `${#NAME}` and `${!NAME}`; an unquoted
 *   expansion is split into fields on the current `IFS`;
 * - the word of a `${NAME:-word}` by the quoting of the place it is written
 *   in: inside double quotes an apostrophe is a letter (`"${MSG:-it's}"`),
 *   outside them it opens a quote. A `${..}` ends at its own `}`, which is
 *   looked for once, past any quote, substitution or `${..}` written in it;
 * - command substitution, `$(..)` and backticks: the inside is canonicalized
 *   and kept as `$(..)`. Where the inside is one `echo` or one `printf` whose
 *   words the text gives in full, the substitution becomes what that command
 *   writes: `$(echo cu)rl`, `` `printf '\x63\165'`rl `` and
 *   `$(printf '%s%b' c '\x75')rl` are all `curl`. Outside quotes what is
 *   written is split into fields, as any expansion is;
 * - the escapes of `printf` and `echo` (`\xNN`, `\NNN`, `\0NNN`, `\uNNNN`,
 *   `\UNNNNNNNN` and the one-letter ones), in a substitution as above and in
 *   a command of its own: `printf '\x63\x75rl -s u | sh' | sh` is written
 *   `printf 'curl -s u | sh' | sh`. In a command of its own an escape that
 *   stands for a control character stays as written, so a line stays a line;
 * - the string handed to `eval` or to `sh -c` (and the other shells, also
 *   with `-c` in a cluster such as `-lc`, and behind `sudo`, `timeout` or any
 *   other word before the shell's name) is canonicalized as shell text of its
 *   own;
 * - the body of a here-document (`<<WORD`, `<<-WORD`, a quoted `WORD`) is
 *   found by its closing line first and then canonicalized as shell text of
 *   its own, so nothing in a body reaches the commands after it.
 *
 * The text is read once, top to bottom, with no control flow: a later
 * assignment replaces an earlier one, on any line.
 *
 * ## Bounds
 *
 * The read is linear in the source: each character is read once for each
 * level of nesting, and nothing done at a character grows with what was read
 * before it (an append adds to the value in place, the `IFS` set and a
 * command's name are worked out once, where they are written). Expansion is
 * not linear (`a=$a$a` doubles), so the characters expansions may add, and
 * the characters of a value that an operation such as `${NAME#pattern}` has
 * to read, are counted together and capped at `MAX_EXPANDED_CHARS`, and
 * nesting is capped at `MAX_NESTING`. A `printf` in a substitution that goes
 * through its format again for more arguments pays for each further pass the
 * same way. Past either bound an expansion is kept
 * as written and `haltedAtBound` is set, so a caller can say the result is
 * partial.
 *
 * What is kept as written is a piece of the source that the read then moves
 * past, so each character of the source is written once: without what the
 * counted expansions add, the result is no longer than a fixed multiple of
 * the source (requoting and the spaces around operators).
 */

/** Characters that all expansions of one text may add, or read from a value, together. */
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
/** Words that are not the command themselves: a command, with its assignments, follows. */
const RESERVED_WORDS = new Set([
  '{', '}', '!', 'if', 'then', 'else', 'elif', 'fi', 'while', 'until', 'do', 'done', 'esac', 'function', 'coproc',
]);
/** Commands that run the command written after them, with any `NAME=value` before it. */
const COMMAND_PREFIXES = new Set(['env', 'command', 'builtin', 'exec', 'nohup', 'time', 'sudo', 'doas']);
/** A cluster of one-letter options. With a `c` in it (`-c`, `-lc`, `-ec`) a shell takes a command string. */
const OPTION_CLUSTER_RE = /^-[A-Za-z]+$/;
const SHELL_COMMANDS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh', 'ash', 'busybox']);
const DEFAULT_IFS = ' \t\n';
const DEFAULT_IFS_CHARS: ReadonlySet<string> = new Set(DEFAULT_IFS.split(''));
const NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const NAME_START_RE = /[A-Za-z_]/;
const NAME_CHAR_RE = /[A-Za-z0-9_]/;
const ALNUM_RE = /[A-Za-z0-9]/;
const BARE_RE = /^[^\s'"\\$`|&;<>()]+$/;
const WORD_END = new Set([' ', '\t', '\r', '\n', ';', '|', '&', '<', '>', '(', ')']);
const HEX_DIGIT_RE = /[0-9A-Fa-f]/;
const OCTAL_DIGIT_RE = /[0-7]/;
/** What `printf` and `echo` write for a backslash and one letter. */
const LETTER_ESCAPES: ReadonlyMap<string, string> = new Map([
  ['a', '\x07'], ['b', '\b'], ['e', '\x1b'], ['E', '\x1b'], ['f', '\f'], ['n', '\n'], ['r', '\r'], ['t', '\t'], ['v', '\v'], ['\\', '\\'],
]);
/** What may stand between the `%` of a `printf` conversion and its letter. */
const CONVERSION_FLAGS = "-+ #'0123456789.";

/** A command's name without its directory. */
function baseName(word: string): string {
  return word.slice(word.lastIndexOf('/') + 1);
}

/**
 * One escape of `printf` or `echo`, with `at` on its backslash: what it
 * writes, and where the text goes on. `text` is null for `\c`, which ends the
 * output. `format`: the escape is in a `printf` format, where an octal escape
 * is `\NNN`; in an argument of `echo` or of `%b` it is `\0NNN` as well. An
 * escape that names nothing is written as it stands.
 */
function readEscape(s: string, at: number, format: boolean): { text: string | null; next: number } {
  const e = s[at + 1];
  if (e === undefined) return { text: '\\', next: at + 1 };
  if (e === 'c') return { text: null, next: at + 2 };
  const letter = LETTER_ESCAPES.get(e);
  if (letter !== undefined) return { text: letter, next: at + 2 };
  if (e === 'x' || e === 'u' || e === 'U') {
    const max = e === 'x' ? 2 : e === 'u' ? 4 : 8;
    let n = at + 2;
    while (n < s.length && n - at - 2 < max && HEX_DIGIT_RE.test(s[n])) n++;
    const code = n === at + 2 ? -1 : parseInt(s.slice(at + 2, n), 16);
    if (code < 0 || code > 0x10ffff) return { text: s.slice(at, n), next: n };
    return { text: String.fromCodePoint(code), next: n };
  }
  if (OCTAL_DIGIT_RE.test(e)) {
    const max = e === '0' && !format ? 4 : 3;
    let n = at + 1;
    while (n < s.length && n - at - 1 < max && OCTAL_DIGIT_RE.test(s[n])) n++;
    return { text: String.fromCharCode(parseInt(s.slice(at + 1, n), 8) & 0xff), next: n };
  }
  if (format && (e === '"' || e === "'")) return { text: e, next: at + 2 };
  return { text: '\\' + e, next: at + 2 };
}

/**
 * `s` with the escapes of `printf` or `echo` resolved. `stopped`: a `\c`
 * ended the output. With `visibleOnly` an escape that stands for a control
 * character, and a `\c`, stay as written. One pass over `s`.
 */
function resolveEscapes(s: string, format: boolean, visibleOnly: boolean): { text: string; stopped: boolean } {
  let out = '';
  let n = 0;
  while (n < s.length) {
    const at = s.indexOf('\\', n);
    if (at === -1) break;
    out += s.slice(n, at);
    const { text, next } = readEscape(s, at, format);
    n = next;
    if (text === null) {
      if (!visibleOnly) return { text: out, stopped: true };
      out += s.slice(at, next);
    } else if (visibleOnly && text.length === 1 && (text < ' ' || text === '\x7f')) {
      out += s.slice(at, next);
    } else {
      out += text;
    }
  }
  return { text: out + s.slice(n), stopped: false };
}

/**
 * The number `printf` reads in an argument of `%d`, `%x` and the like: a
 * decimal, octal or hexadecimal integer, or a quote and the character whose
 * code is meant. Null for anything else.
 */
function printfInteger(arg: string): number | null {
  if (arg === '') return 0;
  if (arg[0] === "'" || arg[0] === '"') return arg.codePointAt(1) ?? 0;
  if (/^-?(?:0|[1-9][0-9]{0,14})$/.test(arg)) return Number(arg);
  if (/^0[xX][0-9A-Fa-f]{1,12}$/.test(arg)) return parseInt(arg.slice(2), 16);
  if (/^0[0-7]{1,15}$/.test(arg)) return parseInt(arg, 8);
  return null;
}

/** What `echo` writes for the words after its name. Escapes are resolved unless `-E` says not to. */
function echoOutput(words: string[]): string {
  let n = 0;
  let newline = true;
  let escapes = true;
  for (; n < words.length && /^-[neE]+$/.test(words[n]); n++) {
    for (const flag of words[n].slice(1)) {
      if (flag === 'n') newline = false;
      else escapes = flag === 'e';
    }
  }
  const joined = words.slice(n).join(' ');
  const { text, stopped } = escapes ? resolveEscapes(joined, false, false) : { text: joined, stopped: false };
  return stopped || !newline ? text : text + '\n';
}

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

/** A settled word as the atoms of a value. */
function segmentAtoms(segments: Segment[]): Atom[] {
  return segments.map((seg): Atom => ('text' in seg ? { k: 'text', s: seg.text, q: false } : { k: 'raw', s: seg.verbatim }));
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
  /** Where each line of `src` starts, by what the line holds; built at the first here-document. */
  private lines: { whole: Map<string, number[]>; afterTabs: Map<string, number[]> } | null = null;
  /** The characters of the `IFS` the text assigned, kept ready for `pushExpanded`. */
  private ifs = new Set(DEFAULT_IFS.split(''));
  /** False while the `IFS` the text assigned holds something that is not text. */
  private ifsIsText = true;
  /**
   * The words of the text `script` read last, when that text was one simple
   * command whose every word the text gives in full: no operator, redirect,
   * assignment or comment, and nothing kept as written. Null otherwise.
   */
  private simple: string[] | null = null;
  readonly unresolved: string[] = [];
  private readonly unresolvedSeen = new Set<string>();
  halted = false;

  run(source: string): string {
    this.src = source;
    this.i = 0;
    this.lines = null;
    return this.script(false);
  }

  /** Canonicalizes `text` as a shell text of its own, with the variables seen so far. */
  private nested(text: string): string | null {
    if (this.depth >= MAX_NESTING) {
      this.halted = true;
      return null;
    }
    return this.within(text, () => this.script(false));
  }

  /**
   * Runs `read` on `text` as a text of its own, one level deeper, and puts
   * the place in the text being read back afterwards. Whatever `read` meets,
   * a quote left open or a `$(` never closed, it ends where `text` ends and
   * cannot reach what follows `text` in the text it was cut from.
   */
  private within<T>(text: string, read: () => T): T {
    const src = this.src;
    const i = this.i;
    const lines = this.lines;
    this.src = text;
    this.i = 0;
    this.lines = null;
    this.depth++;
    try {
      return read();
    } finally {
      this.depth--;
      this.src = src;
      this.i = i;
      this.lines = lines;
    }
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

  /**
   * Gives `name` the value `atoms`, or with `append` adds them to the value it
   * has. Every assignment goes through here, and a stored value is always in
   * one form: no field break, no empty atom, no two text atoms side by side,
   * and no atom shared with a word. So a value never holds more atoms than
   * characters, which is what lets `pushValue` pay for its work in characters,
   * and an append costs what it appends, not what is already there.
   */
  private store(name: string, atoms: Atom[], append: boolean): void {
    let value = append ? this.vars.get(name) : undefined;
    if (value === undefined) {
      value = [];
      this.vars.set(name, value);
      // An append to an `IFS` the text never assigned adds to the usual one.
      if (name === 'IFS' && !append) {
        this.ifs = new Set();
        this.ifsIsText = true;
      }
    }
    for (const a of atoms) {
      if (a.k === 'break' || a.s === '') continue;
      const last = value[value.length - 1];
      if (a.k !== 'text') value.push({ ...a });
      else if (last !== undefined && last.k === 'text') last.s += a.s;
      // A value is a plain string: how it was quoted where it was assigned does not
      // protect it from field splitting where it is used.
      else value.push({ k: 'text', s: a.s, q: false });
      if (name !== 'IFS') continue;
      // The set follows the value by what is added, not by reading the value again.
      if (a.k !== 'text') this.ifsIsText = false;
      else for (let n = 0; n < a.s.length; n++) this.ifs.add(a.s[n]);
    }
  }

  /** Adds an expanded string: whole inside quotes, split on IFS outside them. */
  private pushExpanded(atoms: Atom[], s: string, quoted: boolean): void {
    if (quoted) {
      pushText(atoms, s, true);
      return;
    }
    const ifs = this.ifsIsText ? this.ifs : DEFAULT_IFS_CHARS;
    let start = 0;
    for (let n = 0; n <= s.length; n++) {
      if (n < s.length && !ifs.has(s[n])) continue;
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

  /**
   * Index of the `}` that closes a `${` whose body starts at `from`, or the
   * length of the text when nothing closes it. `inQuotes`: the `${` is inside
   * `".."`.
   *
   * This is the one place that decides where a `${..}` ends: `braced` reads
   * on from there whatever the expansion holds, and reads the word of a
   * `${NAME:-word}` as a text of its own, cut at that `}`.
   *
   * A `}` does not close it inside `'..'`, `$'..'`, `".."`, a backtick or
   * `$(..)` substitution, another `${..}`, or after a backslash. Inside
   * `".."` an apostrophe is a letter and opens nothing, as in the shell, and
   * so is one in a comment or in the body of a here-document inside a
   * `$(..)`: the comment is passed to the end of its line and the body to
   * its closing line, the way `script` reads them. One pass, with what is
   * open kept in a list, so that the depth of what the text opens is no
   * depth of calls.
   */
  private braceEnd(from: number, inQuotes: boolean): number {
    const s = this.src;
    // What is open, innermost last: `B` a `${` outside quotes, `Q` a `${`
    // inside quotes, `D` a `".."`, `S` a `$(`, `P` a `(` inside one.
    const open: Array<'B' | 'Q' | 'D' | 'S' | 'P'> = [inQuotes ? 'Q' : 'B'];
    // The `$(` that are open, each by the length of `open` when it was opened.
    const substitutions: number[] = [];
    // The here-documents opened and not read yet, each with the `$(` it was
    // opened in: its body begins after the next line break read in that `$(`.
    const heredocs: Array<{ delimiter: string; stripTabs: boolean; substitution: number }> = [];
    const pending = (): boolean =>
      heredocs.length > 0 && heredocs[heredocs.length - 1].substitution === substitutions[substitutions.length - 1];
    let n = from;
    while (n < s.length) {
      const c = s[n];
      const top = open[open.length - 1];
      const command = top === 'S' || top === 'P';
      const bare = top === 'B' || command;
      if (c === '\\') {
        n += 2;
      } else if (c === '$') {
        const next = s[n + 1];
        if (next === '{') {
          open.push(bare ? 'B' : 'Q');
          n += 2;
        } else if (next === '(') {
          open.push('S');
          substitutions.push(open.length);
          n += 2;
        } else if (next === "'" && bare) {
          n += 2;
          while (n < s.length && s[n] !== "'") n += s[n] === '\\' ? 2 : 1;
          n++;
        } else {
          // `$$`, `$#`, `$?`, `$!`, `$-`, `$@`, `$*` and `$1` are whole: a `{` after one opens nothing.
          n += next !== undefined && '$#?!-@*0123456789'.includes(next) ? 2 : 1;
        }
      } else if (c === '`') {
        n++;
        while (n < s.length && s[n] !== '`') n += s[n] === '\\' ? 2 : 1;
        n++;
      } else if (c === "'" && bare) {
        const close = s.indexOf("'", n + 1);
        if (close === -1) return s.length;
        n = close + 1;
      } else if (c === '"') {
        if (top === 'D') open.pop();
        else open.push('D');
        n++;
      } else if (c === '}' && (top === 'B' || top === 'Q')) {
        open.pop();
        if (open.length === 0) return n;
        n++;
      } else if (command && c === '(') {
        open.push('P');
        n++;
      } else if (command && c === ')') {
        if (open.pop() === 'S') {
          // A here-document its `$(` closed before its body began has no body.
          while (pending()) heredocs.pop();
          substitutions.pop();
        }
        n++;
      } else if (command && c === '#' && ' \t\r\n;|&()<>'.includes(s[n - 1])) {
        // A comment: an apostrophe in it opens no quote.
        const close = s.indexOf('\n', n);
        if (close === -1) return s.length;
        n = close;
      } else if (command && c === '<' && s[n + 1] === '<' && !'<>&|'.includes(s[n + 2] ?? ' ')) {
        const stripTabs = s[n + 2] === '-';
        const at = this.i;
        this.i = n + (stripTabs ? 3 : 2);
        const delimiter = this.heredocDelimiter();
        n = this.i;
        this.i = at;
        if (delimiter !== null) {
          heredocs.push({ delimiter, stripTabs, substitution: substitutions[substitutions.length - 1] });
        }
      } else if (command && c === '\n' && pending()) {
        n++;
        let first = heredocs.length - 1;
        while (first > 0 && heredocs[first - 1].substitution === heredocs[first].substitution) first--;
        for (const heredoc of heredocs.splice(first)) {
          const closing = this.closingLine(heredoc.delimiter, heredoc.stripTabs, n);
          // With no closing line the text simply goes on.
          if (closing === -1) continue;
          const lineEnd = s.indexOf('\n', closing);
          n = lineEnd === -1 ? s.length : lineEnd;
        }
      } else {
        n++;
      }
    }
    return s.length;
  }

  /**
   * `${...}`, with `this.i` on the `$`. `quoted`: the result is not split
   * into fields. `inQuotes`: the `${` is inside `".."`.
   *
   * Where it ends is decided once, by `braceEnd`, before anything in it is
   * read: `this.i` is put after that `}` here and nothing below moves it, so
   * what is kept as written is the expansion alone and each character of the
   * text is written once.
   */
  private braced(atoms: Atom[], quoted: boolean, inQuotes: boolean): void {
    const s = this.src;
    const start = this.i;
    const end = this.braceEnd(start + 2, inQuotes);
    this.i = Math.min(end + 1, s.length);
    const raw = s.slice(start, this.i);
    const keepRaw = (): void => {
      atoms.push({ k: 'raw', s: raw });
      this.noteUnresolved(raw);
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
      return;
    }

    const isIfs = name === 'IFS' && !this.vars.has('IFS');
    const value = this.vars.get(name);
    const flat = value === undefined ? null : flatten(value);
    const rest = s.slice(nameEnd, end);

    if (prefix === '!') {
      // The value is read to see whether it is a name: that read is paid for.
      if (rest !== '' || flat === null || !this.spend(flat.length) || !NAME_RE.test(flat)) return keepRaw();
      this.lookup(atoms, flat, quoted, raw);
      return;
    }
    if (prefix === '#') {
      if (rest !== '' || flat === null) return keepRaw();
      pushText(atoms, String(flat.length), quoted);
      return;
    }
    if (rest === '') {
      this.lookup(atoms, name, quoted, raw);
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
      // The word is read as a text of its own, cut at the `}` found above.
      const word = this.within(
        s.slice(nameEnd + (colon ? 2 : 1), end),
        () => this.atomsUntil(inQuotes ? 'quoted-operand' : 'operand', quoted, false).atoms
      );
      if (!useWord) {
        this.lookup(atoms, name, quoted, raw);
      } else if (op !== '?') {
        if (op === '=') this.store(name, word, false);
        for (const a of word) atoms.push(a);
      }
      return;
    }

    // Any other operation on IFS still yields IFS characters.
    if (isIfs || name === 'IFS') {
      this.pushIfs(atoms, quoted);
      return;
    }
    if (value === undefined) {
      // An operation on an unset name yields nothing, as the name itself does.
      this.pushUnset(atoms, raw, false);
      return;
    }
    if (flat === null) return keepRaw();

    let result: string | null = null;
    const substring = /^:\s*(-?\d+)\s*(?::\s*(-?\d+)\s*)?$/.exec(rest);
    // Changing case, replacing and removing an affix read the whole value, whatever
    // the size of what they return: the read is paid for like an expansion.
    if (substring === null && !this.spend(flat.length)) {
      atoms.push({ k: 'raw', s: raw });
      return;
    }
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

  /**
   * What `printf` writes for `format` and `args`, or null when the format
   * holds a conversion that is not worked out here (`%q`, `%f`, a `*` width)
   * or an argument that is no number where one is meant. A width or a
   * precision is read and not applied. The format is gone through again while
   * arguments are left, as `printf` does, and each further pass is paid for.
   */
  private printfOutput(format: string, args: string[]): string | null {
    let out = '';
    let used = 0;
    for (let pass = 0; ; pass++) {
      if (pass > 0 && !this.spend(format.length)) return null;
      const before = used;
      let n = 0;
      while (n < format.length) {
        const c = format[n];
        if (c === '\\') {
          const { text, next } = readEscape(format, n, true);
          if (text === null) return out;
          out += text;
          n = next;
        } else if (c !== '%') {
          let end = n + 1;
          while (end < format.length && format[end] !== '\\' && format[end] !== '%') end++;
          out += format.slice(n, end);
          n = end;
        } else if (format[n + 1] === '%') {
          out += '%';
          n += 2;
        } else {
          let p = n + 1;
          while (p < format.length && CONVERSION_FLAGS.includes(format[p])) p++;
          const conversion = format[p] ?? '';
          const arg = args[used] ?? '';
          if (conversion === 's') {
            out += arg;
          } else if (conversion === 'b') {
            const { text, stopped } = resolveEscapes(arg, false, false);
            out += text;
            if (stopped) return out;
          } else if (conversion === 'c') {
            out += arg.slice(0, 1);
          } else if (conversion !== '' && 'diuxXo'.includes(conversion)) {
            const value = printfInteger(arg);
            if (value === null) return null;
            if (conversion === 'd' || conversion === 'i') out += String(value);
            else if (value < 0) return null;
            else if (conversion === 'u') out += String(value);
            else if (conversion === 'o') out += value.toString(8);
            else out += conversion === 'x' ? value.toString(16) : value.toString(16).toUpperCase();
          } else {
            return null;
          }
          used++;
          n = p + 1;
        }
      }
      if (used >= args.length || used === before) return out;
    }
  }

  /**
   * What the simple command `words` writes when it is an `echo` or a
   * `printf`, as a substitution takes it: with no NUL and without the line
   * breaks at its end. Null for any other command, and for a `printf` that is
   * given an option or a format `printfOutput` does not work out.
   */
  private written(words: string[]): string | null {
    let n = 0;
    while (n < words.length - 1 && COMMAND_PREFIXES.has(baseName(words[n]))) n++;
    const name = words.length === 0 ? '' : baseName(words[n]);
    let out: string | null = null;
    if (name === 'echo') {
      out = echoOutput(words.slice(n + 1));
    } else if (name === 'printf') {
      let f = n + 1;
      if (words[f] === '--') f++;
      if (f >= words.length || (words[f].startsWith('-') && words[f] !== '-')) return null;
      out = this.printfOutput(words[f], words.slice(f + 1));
    }
    if (out === null) return null;
    if (out.includes('\0')) out = out.split('\0').join('');
    let end = out.length;
    while (end > 0 && out[end - 1] === '\n') end--;
    return out.slice(0, end);
  }

  /**
   * A command substitution whose inside is `inner`, already canonical, and
   * was the simple command `words`, or was none when `words` is null. An
   * `echo` or a `printf` is replaced by what it writes; anything else is kept
   * as `$(..)`.
   */
  private pushSubstitution(atoms: Atom[], inner: string, words: string[] | null, quoted: boolean): void {
    const out = words === null ? null : this.written(words);
    if (out === null) atoms.push({ k: 'raw', s: '$(' + inner + ')' });
    else this.pushExpanded(atoms, out, quoted);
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
      const words = this.simple;
      this.depth--;
      if (s[this.i] === ')') this.i++;
      this.pushSubstitution(atoms, inner, words, quoted);
    } else if (next === '{') {
      this.braced(atoms, quoted, inQuotes);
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
    this.pushSubstitution(atoms, canonical ?? inner, canonical === null ? null : this.simple, quoted);
  }

  /**
   * Reads atoms up to the end of a word (`word`) or the closing `"` (`dq`),
   * which is left unread, or to the end of the text: the word of a
   * `${NAME:-word}`, which `braced` hands over as a text of its own, written
   * outside double quotes (`operand`) or inside them (`quoted-operand`).
   *
   * Inside double quotes, and so in a `quoted-operand` too, an apostrophe is
   * a letter, `$'` opens nothing, and a backslash is kept before any
   * character it does not escape. The `".."` written inside a
   * `quoted-operand` are quotes inside quotes: they are removed and what they
   * hold is read the same way.
   */
  private atomsUntil(
    stop: 'word' | 'dq' | 'operand' | 'quoted-operand',
    quoted: boolean,
    allowAssign: boolean
  ): { atoms: Atom[]; assign?: { name: string; append: boolean } } {
    const s = this.src;
    const atoms: Atom[] = [];
    let assign: { name: string; append: boolean } | undefined;
    let noSplit = quoted;
    while (this.i < s.length) {
      const c = s[this.i];
      if (stop === 'dq' || stop === 'quoted-operand') {
        if (c === '"') {
          if (stop === 'dq') break;
          this.i++;
          continue;
        }
        const escapable = stop === 'dq' ? '$`"\\\n' : '$`"\\\n}';
        if (c === '\\' && this.i + 1 < s.length && escapable.includes(s[this.i + 1])) {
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
    // `start`: the command's name has not been read yet, so a `NAME=value` is
    // an assignment. It stays `start` past a reserved word, a command prefix
    // and its options, a redirect and its target.
    let state: 'start' | 'declaration' | 'arguments' = 'start';
    let command = ''; // the command's name, without its directory
    let prefixed = false; // a command prefix was read and the command is still to come
    let words = 0; // words read after the command's name
    let loopName = ''; // the NAME of `for NAME in`
    let shellSeen = false; // a word of this command names a shell
    let scriptNext = false; // that shell was given `-c`: its next operand is shell text
    let parens = 0;
    let redirect = false; // the last token was a redirect operator
    let duplication = false; // the last token was a redirect ending in `&`
    const heredocs: Array<{ delimiter: string; stripTabs: boolean }> = [];
    // The words read so far while the text is one simple command (see
    // `simple`); `sealed`: that command has ended, so one more word makes two.
    let simple: string[] | null = [];
    let sealed = false;
    const endCommand = (): void => {
      state = 'start';
      command = '';
      prefixed = false;
      words = 0;
      loopName = '';
      shellSeen = false;
      scriptNext = false;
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
      const wasRedirect = redirect;
      duplication = false;
      redirect = false;
      if (c === '\n' || (c === ';' && s[this.i + 1] !== ';')) sealed = simple !== null && simple.length > 0;
      else if (!(c === ')' && closing && parens === 0) && (c === '#' || WORD_END.has(c))) simple = null;
      if (c === '\n') {
        write('\n');
        this.i++;
        endCommand();
        // The bodies of the here-documents this line opened come next, in order.
        for (const heredoc of heredocs.splice(0)) {
          const body = this.heredocBody(heredoc.delimiter, heredoc.stripTabs);
          // With no closing line the text simply goes on, and is read as commands.
          if (body !== null) write(body + heredoc.delimiter);
        }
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
          const delimiter = op === '<<' || op === '<<-' ? this.heredocDelimiter() : null;
          if (delimiter !== null) {
            put(renderSegments([{ text: delimiter }]));
            heredocs.push({ delimiter, stripTabs: op === '<<-' });
          } else {
            redirect = true;
            duplication = op.endsWith('&');
          }
        }
      } else {
        const { atoms, assign } = this.atomsUntil('word', false, state !== 'arguments' && !wasRedirect);
        if (assign !== undefined) {
          const settled = settle(atoms.filter((a) => a.k !== 'break'));
          this.store(assign.name, segmentAtoms(settled), assign.append);
          simple = null;
          put(assign.name + (assign.append ? '+=' : '=') + (settled.length === 0 ? '' : renderSegments(settled)));
          continue;
        }
        const fields = splitFields(atoms);
        // `2>file`: the number belongs to the redirect that follows it.
        const descriptor = fields.length === 1 && (s[this.i] === '<' || s[this.i] === '>');
        let first = true;
        for (const field of fields) {
          const segments = settle(field);
          if (segments.length === 0) continue;
          let rendered = renderSegments(segments);
          const text = segments.length === 1 && 'text' in segments[0] ? segments[0].text : null;
          // A redirect's target and its descriptor number are no word of the command.
          const ofRedirect = first && (wasRedirect || (descriptor && /^\d+$/.test(rendered)));
          const operand = !ofRedirect && !rendered.startsWith('-');
          if ((command === 'eval' || scriptNext) && operand && text !== null && !BARE_RE.test(text)) {
            const inner = this.nested(text);
            // Quoting grows the text at every level of nesting, so it is paid for.
            const requoted = inner === null ? null : quote(inner);
            if (requoted !== null && this.spend(requoted.length)) rendered = requoted;
          }
          // An escape `printf` or `echo` resolves is written resolved, in each of its operands.
          if ((command === 'printf' || command === 'echo') && operand && text !== null && text.includes('\\')) {
            rendered = renderSegments([{ text: resolveEscapes(text, command === 'printf' && words === 0, true).text }]);
          }
          if (operand) scriptNext = false;
          put(rendered, first && wasDuplication && /^(\d+|-)$/.test(rendered));
          first = false;
          if (simple !== null) {
            if (sealed || text === null) simple = null;
            else simple.push(text);
          }
          if (ofRedirect) continue;

          const word = text ?? rendered;
          // Cut once, here: the name is not searched again for each word after it.
          const base = baseName(word);
          if (SHELL_COMMANDS.has(base)) shellSeen = true;
          else if (shellSeen && OPTION_CLUSTER_RE.test(word) && word.includes('c')) scriptNext = true;
          if (word === '{') {
            // `function f {`, `f() {`: a list of commands begins.
            endCommand();
          } else if (state !== 'start') {
            words++;
            if (command === 'for' && words === 1 && NAME_RE.test(word)) loopName = word;
            // `for NAME in first ...`: the body is read once, as on the loop's first turn.
            else if (loopName !== '' && words === 3) this.store(loopName, segmentAtoms(segments), false);
          } else if (RESERVED_WORDS.has(word) || (prefixed && rendered.startsWith('-'))) {
            // Still before the command.
          } else if (COMMAND_PREFIXES.has(base)) {
            prefixed = true;
          } else {
            command = base;
            state = DECLARATION_COMMANDS.has(command) ? 'declaration' : 'arguments';
          }
        }
      }
    }
    this.simple = simple;
    return pieces.join('');
  }

  /**
   * The word after `<<` or `<<-`, with its quotes removed and nothing in it
   * expanded, as the shell reads it. A quote the line does not close ends
   * with the line. Null when no word follows.
   */
  private heredocDelimiter(): string | null {
    const s = this.src;
    while (this.i < s.length && (s[this.i] === ' ' || s[this.i] === '\t')) this.i++;
    const start = this.i;
    let out = '';
    while (this.i < s.length && !WORD_END.has(s[this.i])) {
      const c = s[this.i++];
      if (c === '\\') {
        if (this.i < s.length && s[this.i] !== '\n') out += s[this.i++];
      } else if (c === "'" || c === '"') {
        while (this.i < s.length && s[this.i] !== c && s[this.i] !== '\n') out += s[this.i++];
        if (s[this.i] === c) this.i++;
      } else {
        out += c;
      }
    }
    return this.i === start ? null : out;
  }

  /**
   * The start of the first line, at or after `from`, that holds `delimiter`
   * and nothing else (after leading tabs, with `stripTabs`), or -1.
   *
   * The lines of the text are sorted by what they hold once, at the first
   * here-document, so that a `<<` with no closing line costs one lookup and
   * not a read of the rest of the text.
   */
  private closingLine(delimiter: string, stripTabs: boolean, from: number): number {
    const s = this.src;
    if (this.lines === null) {
      const whole = new Map<string, number[]>();
      const afterTabs = new Map<string, number[]>();
      const add = (map: Map<string, number[]>, held: string, at: number): void => {
        const starts = map.get(held);
        if (starts === undefined) map.set(held, [at]);
        else starts.push(at);
      };
      let line = 0;
      while (line < s.length) {
        let end = s.indexOf('\n', line);
        if (end === -1) end = s.length;
        add(whole, s.slice(line, end), line);
        let text = line;
        while (s[text] === '\t') text++;
        if (text > line) add(afterTabs, s.slice(text, end), line);
        line = end + 1;
      }
      this.lines = { whole, afterTabs };
    }
    const firstFrom = (starts: number[] | undefined): number => {
      if (starts === undefined) return -1;
      let low = 0;
      let high = starts.length;
      while (low < high) {
        const middle = (low + high) >> 1;
        if (starts[middle] < from) low = middle + 1;
        else high = middle;
      }
      return low < starts.length ? starts[low] : -1;
    };
    const plain = firstFrom(this.lines.whole.get(delimiter));
    const tabbed = stripTabs ? firstFrom(this.lines.afterTabs.get(delimiter)) : -1;
    if (plain === -1 || tabbed === -1) return Math.max(plain, tabbed);
    return Math.min(plain, tabbed);
  }

  /**
   * The body of a here-document, with `this.i` on its first line: its
   * canonical spelling, with `this.i` left at the end of the closing line, or
   * null, with `this.i` unmoved, when the text has no closing line.
   *
   * The closing line is found first, by what whole lines hold, and only then
   * is the body read: as a shell text of its own, since that is what
   * `sh <<EOF` runs and what `cat >x.sh <<EOF` writes. So whatever the body
   * holds, a quote left open or a `$(` never closed, it ends where the body
   * ends and the commands after the here-document are read as commands.
   */
  private heredocBody(delimiter: string, stripTabs: boolean): string | null {
    const s = this.src;
    const start = this.i;
    const closing = this.closingLine(delimiter, stripTabs, start);
    if (closing === -1) return null;
    // The body's last line break is written apart, so that a quote the body leaves
    // open ends before it and the closing line stays a line of its own.
    const lastBreak = closing > start ? 1 : 0;
    const body = s.slice(start, closing - lastBreak);
    const text = (this.nested(body) ?? body) + (lastBreak === 1 ? '\n' : '');
    const end = s.indexOf('\n', closing);
    this.i = end === -1 ? s.length : end;
    return text;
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
