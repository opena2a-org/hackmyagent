/**
 * Verify-command generator (issue #141).
 *
 * Produces a shell command the user can run to confirm a finding's flagged
 * trigger exists at the cited location. Strictly data-driven: the line number
 * comes from the finding's structured evidence (v2 schema, #140) or the
 * legacy `line` field. If neither is present the generator returns
 * `undefined` and the renderer omits the Verify line entirely.
 *
 * Prior versions fell back to category-wide templates (e.g.
 * `grep -in "key|token|secret|password" <file>` for Credential findings).
 * Those templates routinely returned content unrelated to the actual trigger
 * — on `.clinerules:3` Credential Forwarding the regex returned 16 matches,
 * none of them line 3 — which trained users to dismiss real findings as
 * false positives. Templates are gone; "no Verify" is strictly better than
 * "wrong Verify".
 *
 * Standard: `~/.claude/instructions/cli-finding-ux-standard.md` § The bar,
 * item 3 (Verify command must verify the flagged trigger).
 */

import { basename, dirname, isAbsolute, join } from 'node:path';

import type { Evidence } from '../types/finding-evidence';
import { citationPath } from './shell-quote';

/**
 * One definition, kept where the pure line-derivation logic lives so the two
 * adapter boundaries can use it without importing this module (which reaches
 * the filesystem). Re-exported here because this is the module the rest of the
 * tree — and `__tests__/ui/verify-command.test.ts` — already imports it from.
 */
import { firstLineFromEvidence } from '../types/finding-location';
export { firstLineFromEvidence };

/** Minimal shape — generator only reads location data. */
export interface VerifyCommandInput {
  file?: string;
  line?: number;
  evidence?: Evidence;
  /** #536 — the commit `file` is read at, for a finding from git history. */
  commit?: string;
  /** Selects the `test -e` form for the two checks in `ABSENT_FILE_CHECKS`. */
  checkId?: string;
}

/**
 * The checks whose finding is that a path is absent, so the record carries no
 * line. SANDBOX-001 names that path as its `file`; DEP-001 names the
 * `package.json` the lock file belongs beside (#1225), and the path tested is
 * in the same directory (`absentPath`).
 * The value is the name the scanner itself writes for that path
 * (`checkDependencySecurity`, `checkSandboxing`); it is the only text put
 * inside the double quotes of the command, so nothing from the record reaches
 * a place where the shell would expand it.
 *
 * Keyed on the exact check id. Every other record with no line, GIT-001
 * included, still gets no Verify.
 */
const ABSENT_FILE_CHECKS: ReadonlyMap<string, string> = new Map([
  ['DEP-001', 'package-lock.json'],
  ['SANDBOX-001', 'Dockerfile'],
]);

/**
 * POSIX shell-escape a path for interpolation into a single-quoted command.
 * Returns undefined when the path contains characters that cannot be safely
 * rendered (control chars, newlines, null bytes) — the caller must skip
 * emitting the verify command rather than display a dangerous copy-paste.
 */
export function shellEscapePath(p: string): string | undefined {
  if (/[\x00-\x1f\x7f]/.test(p)) return undefined;
  return "'" + p.replace(/'/g, "'\\''") + "'";
}

/** True for a usable 1-based line number. */
function isUsableLine(line: number | undefined): line is number {
  return line !== undefined && Number.isInteger(line) && line >= 1;
}

/**
 * The path operand of a Verify, quoted. With a scan root the path is joined
 * onto it and rendered through `citationPath`; a root that cannot be named
 * falls back to the target-relative form (see `generateVerifyCommand`).
 * `undefined` when the finding's own path cannot be written as an operand.
 */
function verifyOperand(file: string, scanRoot: string | undefined): string | undefined {
  if (scanRoot === undefined) return shellEscapePath(file);

  const shown = isAbsolute(file) ? file : join(scanRoot, file);
  // Rootful first; on a root that cannot be named, the target-relative form.
  // Both go through `citationPath`, so the finding's own path is held to the
  // same test either way — only the root is allowed to drop out.
  return citationPath(shown) ?? citationPath(file) ?? undefined;
}

/**
 * Generate a "Verify:" shell command for a finding. Returns `undefined`
 * when no data-driven Verify is possible (no file, or no line from either
 * evidence or the legacy `line` field, unless the record is one of
 * `ABSENT_FILE_CHECKS`).
 *
 * Order of precedence for the line number:
 *   1. `evidence.lines[0].n` (or the equivalent for absence/mixed shapes)
 *   2. `f.line` (legacy field — still populated by many emit sites)
 *
 * No category templates. Findings whose detector throws away the line
 * number get no Verify command — the omission signals to the population
 * audit that the emit site needs `line` plumbed in.
 *
 * `scanRoot` (#286) is the directory the finding's `file` is relative to.
 * `f.file` is TARGET-relative, so without the root the emitted command only
 * runs when the reader's shell happens to sit at the scan target: scanning an
 * absolute path from `$HOME` produced 68 unique `sed` commands of which 0 ran.
 * When `scanRoot` is supplied the path is joined and rendered through
 * `citationPath`, which — unlike `shellEscapePath`, which predates it — also
 * makes a leading `-` an operand.
 *
 * THE HAZARD TEST APPLIES TO THE FINDING'S OWN PATH, NOT TO THE ROOT WE JOIN
 * ONTO IT. `citationPath` refuses a path carrying a `\p{Cf}` or similar
 * invisible character, because such a path renders as something other than the
 * bytes a command would act on. That refusal is about ATTACKER-CONTROLLED
 * names: `f.file` comes out of the scanned tree. The scan root is the operator's
 * own argument, already printed in the report header — and testing the JOINED
 * path let one invisible character anywhere in it suppress the `Verify:` for
 * EVERY finding in the report. Measured on a directory named `zwj-<ZWJ>-proj`:
 * three `Verify: sed` lines before, zero after, while `SKILL.md:13` still
 * printed — the line was known and the file nameable, and the reader was given
 * no command anyway. Score and finding count were byte-identical, which is why
 * a regression check comparing findings and scores could not see it.
 *
 * So a root that cannot be named falls back to the TARGET-RELATIVE citation
 * rather than to nothing. That is exactly what this function emitted before the
 * root existed, and what it still emits for callers that pass no root, so the
 * fallback cannot be worse than the previous behaviour. The finding's own path
 * keeps the stronger `citationPath` test on both branches.
 *
 * NO LINE, NO `sed` — ON EVERY PATH, WITH OR WITHOUT A ROOT. The one command
 * a record with no line can get is `absentFileVerifyCommand`'s, for the two
 * checks whose trigger is that a path does not exist. An earlier
 * revision of the #286 fix degraded the rootful path to `cat <path>` on the
 * theory that a weaker citation beats a silent omission. It does not. Measured
 * on `test/hma`, that branch rendered
 *
 *     CRITICAL  .env Not Ignored
 *     Verify: cat <target>/.env
 *     CRITICAL  Private Key Files
 *     Verify: cat <target>/.opena2a/credvault/store.key
 *     (the vault key `fix-all` wrote in-tree at the time — #431; it writes none now)
 *
 * — a security scanner instructing the reader to print an entire secret file to
 * a terminal, on findings whose flagged trigger (`.env` is not listed in
 * `.gitignore`; a `.key` file exists at this path) `cat` does not verify at all.
 * The whole reason `generateVerifyCommand` refuses category templates is that a
 * command which does not verify the trigger trains readers to dismiss real
 * findings; `cat` is that same defect plus a credential disclosure. The branch
 * is gone, along with the filesystem probe it needed and the two-root split that
 * existed only to answer "does this file exist" for it.
 */
export function generateVerifyCommand(
  f: VerifyCommandInput,
  scanRoot?: string,
): string | undefined {
  if (!f.file) return undefined;

  const line = firstLineFromEvidence(f.evidence) ?? f.line;
  if (!isUsableLine(line)) return absentFileVerifyCommand(f, scanRoot);

  if (f.commit !== undefined) return historyVerifyCommand(f.commit, f.file, line, scanRoot);

  const quoted = verifyOperand(f.file, scanRoot);
  if (!quoted) return undefined;

  return `sed -n '${line}p' ${quoted}`;
}

/**
 * The Verify for a record of `ABSENT_FILE_CHECKS` with no line: the trigger
 * is that the named path does not exist, so the command tests exactly that
 * and prints `<name> absent` when it holds. It reads no file content.
 *
 * A record read from a commit gets none: the path would be tested in the
 * working tree, which is not where the record was read.
 */
function absentFileVerifyCommand(
  f: VerifyCommandInput,
  scanRoot: string | undefined,
): string | undefined {
  if (!f.file || f.commit !== undefined || f.checkId === undefined) return undefined;
  const name = ABSENT_FILE_CHECKS.get(f.checkId);
  if (name === undefined) return undefined;

  const quoted = verifyOperand(absentPath(f.checkId, f.file, name), scanRoot);
  if (!quoted) return undefined;

  return `test -e ${quoted} || echo "${name} absent"`;
}

/** The path an `ABSENT_FILE_CHECKS` record says is not there. */
function absentPath(checkId: string, file: string, name: string): string {
  if (checkId !== 'DEP-001' || basename(file) !== 'package.json') return file;
  return join(dirname(file), name);
}

/**
 * #536 — the Verify for a finding read from a commit. The path may not exist
 * in the working tree, so `sed` on it verifies nothing; the line is read from
 * the commit instead. `<commit>:./<path>` is resolved against the directory
 * `-C` names, which is the scan target the path is relative to, so the
 * command is right for a target below the repository root too.
 *
 * A commit that is not a full hex object name is not one this tool produced,
 * and gets no Verify rather than a command built from it.
 */
function historyVerifyCommand(
  commit: string,
  file: string,
  line: number,
  scanRoot: string | undefined,
): string | undefined {
  if (!/^[0-9a-f]{40}([0-9a-f]{24})?$/.test(commit)) return undefined;
  const object = citationPath(`${commit.slice(0, 12)}:./${file}`);
  if (!object) return undefined;
  const root = scanRoot === undefined ? null : citationPath(scanRoot);
  const git = root ? `git -C ${root} show` : 'git show';
  return `${git} ${object} | sed -n '${line}p'`;
}

/**
 * A fix citation whose operand is the finding's OWN file, rebased onto the
 * scan root (#524).
 *
 * `f.file` is TARGET-relative, and some emit sites build their `fix` from it:
 * SUPPLY-001 cites `hackmyagent check SKILL.md`. That command only runs when
 * the reader's shell sits at the scan target; `secure ./skill-out` run from the
 * parent printed it, and pasting it failed with "Invalid skill identifier".
 * `generateVerifyCommand` solved the same problem for `Verify:` (#286) by
 * joining the root at render time, because only the renderer knows the root
 * (for a single-file target the scanner saw an isolated temp copy). This does
 * the same join for the one operand whose meaning is certain: the exact token
 * the emit site produced from `f.file`.
 *
 * Narrow on purpose. Only `hackmyagent <verb> <own file>` is rewritten, along
 * with the commands the steganography checks cite (#1017): `LC_ALL=C grep -nbo
 * "<pattern>" <own file>` (UNICODE-STEGO-004), `perl -CSD -i -pe '<script>'
 * <own file>` (UNICODE-STEGO-001) and `node -e '<script>' <own file>`
 * (UNICODE-STEGO-003), and the `--prefix <directory of own file>` of the
 * `npm install` DEP-001 cites (#1225). Pasted from the parent of the target, `xxd tags.js`
 * answered `tags.js: No such file or directory` while the `Verify:` line of the
 * same finding named the file in full. The operand must be the whole token;
 * any other operand (a package name, `.`, a different path) is left exactly as
 * authored, and a root or path that cannot be named truthfully leaves the text
 * unchanged. Text channels only: JSON `fix` fields stay target-relative, like
 * every other JSON fix.
 */
export function rebaseOwnFileCitation(
  text: string,
  file: string | undefined,
  scanRoot: string | undefined,
): string {
  if (!text || !file || scanRoot === undefined || isAbsolute(file)) return text;
  if (basename(file) === 'package.json') text = rebaseManifestPrefix(text, dirname(file), scanRoot);
  const own = citationPath(file);
  if (own === null) return text;
  const rebased = citationPath(join(scanRoot, file));
  if (rebased === null || rebased === own) return text;
  const escaped = own.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`(\\b(?:hackmyagent [a-z][a-z0-9-]*|xxd|LC_ALL=C grep -nbo "[^"]*"|node -e '[^']*'|perl -CSD -i -pe '[^']*') )${escaped}(?=$|\\s|\`)`, 'g');
  // A replacer FUNCTION: `rebased` is a path, and `$&` or `$1` inside a
  // replacement STRING would be read as a pattern (#600).
  return text.replace(re, (_m, head: string) => head + rebased);
}

/** The `--prefix` operand of a DEP-001 fix, joined onto the scan root as the own-file operand is. */
function rebaseManifestPrefix(text: string, dir: string, scanRoot: string): string {
  const own = citationPath(dir);
  const rebased = citationPath(join(scanRoot, dir));
  if (own === null || rebased === null) return text;
  const head = '`npm install --package-lock-only --ignore-scripts --prefix ';
  // `split` and `join`, so no character of a path is read as a pattern.
  return text.split(`${head}${own}\``).join(`${head}${rebased}\``);
}
