/**
 * Which arguments of an MCP server entry carry a credential.
 *
 * Shared by the SEM-MCP-003 detector (`mcp-config.ts`), which reports them,
 * and the evidence step (`evidence.ts`), which masks them out of every line it
 * records. One definition, so a value the detector reports is a value the
 * evidence step masks. The vendor patterns stay in `mcp-config.ts`
 * (`SECRET_ARG_PATTERNS`), the one place they are written, and are passed in.
 */

/** Key-name pattern for secret args: the flag whose NEXT argument is the value. */
export const SECRET_KEY_ARG = /^--(token|key|secret|password|api[-_]?key|auth|credential)$/i;

/**
 * A flag or variable name that names a credential, read inside one argument or
 * one command string: `--token=<v>`, `--api-key <v>`, `API_TOKEN=<v>`.
 * Wider than `SECRET_KEY_ARG` on purpose: masking more of a line costs a
 * shorter quote, masking less costs a credential.
 */
const SECRET_NAME =
  '[A-Za-z0-9_-]*(?:token|secret|passw(?:or)?d|pwd|api[-_]?key|apikey|access[-_]?key|private[-_]?key|credential|auth)[A-Za-z0-9_-]*|key';

/** `--name=value` / `-name=value` / `--name value` inside a string. Group 1 the flag, group 2 the value. */
const FLAG_VALUE = new RegExp(`(?:^|[\\s"'])(--?(?:${SECRET_NAME}))(?:=|\\s+)([^\\s"'\`]+)`, 'gi');

/** `NAME=value` inside a string, NAME naming a credential. Group 1 the name, group 2 the value. */
const ASSIGNED_VALUE = new RegExp(`(?:^|[\\s"'(;&|])((?:${SECRET_NAME}))=([^\\s"'\`;&|)]+)`, 'gi');

/** `Bearer <v>` / `Basic <v>` inside a string. Group 1 the scheme word, group 2 the value. */
const AUTH_SCHEME_VALUE = /\b(bearer|basic)\s+([^\s"'`]+)/gi;

/**
 * Every credential value one argument list declares: the argument after a
 * `SECRET_KEY_ARG` flag (unless it is itself a flag), a value a secret-named
 * flag or variable is given inside one argument, and every part of an
 * argument one of `patterns` (SEM-MCP-003's `SECRET_ARG_PATTERNS`) matches.
 */
export function secretArgValues(args: readonly string[], patterns: readonly RegExp[]): string[] {
  const values: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (SECRET_KEY_ARG.test(arg) && i + 1 < args.length) {
      const next = args[i + 1];
      if (next && !next.startsWith('-')) values.push(next);
    }
    for (const pattern of patterns) {
      const m = new RegExp(pattern.source, pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`);
      // From where the pattern matched to the end of that word: a pattern can
      // match a vendor prefix alone, and the prefix is not the credential.
      for (const hit of arg.matchAll(m)) values.push(/^\S+/.exec(arg.slice(hit.index ?? 0))?.[0] ?? hit[0]);
    }
    values.push(...secretValuesInText(arg));
  }
  return values;
}

/**
 * Every credential value a free-standing string names: the value given to a
 * secret-named flag or variable, and the token after `Bearer` or `Basic`.
 * The value is returned alone, so masking it keeps the flag or name.
 */
export function secretValuesInText(text: string): string[] {
  const values: string[] = [];
  for (const re of [FLAG_VALUE, ASSIGNED_VALUE, AUTH_SCHEME_VALUE]) {
    re.lastIndex = 0;
    for (const m of text.matchAll(re)) {
      const value = m[2];
      if (value && !value.startsWith('-')) values.push(value);
    }
  }
  return values;
}
