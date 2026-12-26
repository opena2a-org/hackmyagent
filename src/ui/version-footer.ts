/**
 * Gate for the `Scanned with hackmyagent vX.Y.Z` footer (#202).
 *
 * The footer is a human-readable trailer, so it may only ever reach a
 * human-readable stream. #202 shipped it gated on `--json` alone:
 *
 *   if (VERSION_FOOTER_COMMANDS.has(cmd) && !ciMode && !opts().json)
 *
 * `secure` also accepts `-f, --format <text|json|sarif|html|asp|asff>`, and
 * documents `--json` as *deprecated in favour of `--format json`*. So the
 * deprecated path was protected and every recommended one was not: the
 * footer was appended after the closing brace of the document.
 *
 * (`scan-soul` and `detect` declare only `--json`, no `--format`. The gate
 * below is written against the resolved format anyway, so it stays correct
 * if either grows one.)
 *
 *   $ hackmyagent secure <dir> --format sarif
 *     ...
 *     }
 *     Scanned with hackmyagent v0.25.1     <- JSON.parse fails here
 *
 * That breaks `--format json` for any scripted consumer and breaks SARIF
 * upload to the GitHub Security tab, which is the entire point of the SARIF
 * writer. The version is already carried inside those payloads as the
 * top-level `hackmyagentVersion` field, so suppressing the trailer loses
 * nothing.
 *
 * The rule is therefore about the *resolved* format, not about one flag:
 * emit only when the command is rendering text for a person.
 */

/**
 * Commands whose text report closes with `Scanned with hackmyagent vX.Y.Z`:
 * each of them examines a target and reports on it.
 */
export const SCAN_FOOTER_COMMANDS: ReadonlySet<string> = new Set([
  'secure',
  'detect',
  'scan-soul',
  'check',
  'fix-all',
  'attack',
  'red-team',
  'scan',
  'scan-text',
  'wild',
]);

/**
 * Commands whose text output closes with a plain `hackmyagent vX.Y.Z`: they
 * report on a lookup or change files and scan nothing, so "Scanned with"
 * would be untrue of them (#505).
 */
export const TOOL_FOOTER_COMMANDS: ReadonlySet<string> = new Set([
  'trust',
  'explain',
  'rollback',
  'harden-soul',
]);

/** Commands that close with the version footer. */
export const VERSION_FOOTER_COMMANDS: ReadonlySet<string> = new Set([
  ...SCAN_FOOTER_COMMANDS,
  ...TOOL_FOOTER_COMMANDS,
]);

/** The footer line for `command`, uncoloured and unindented. */
export function versionFooterText(command: string, version: string): string {
  return SCAN_FOOTER_COMMANDS.has(command)
    ? `Scanned with hackmyagent v${version}`
    : `hackmyagent v${version}`;
}

export interface VersionFooterContext {
  /** Commander's resolved command name. */
  command: string;
  /** Global `--ci` mode: output must stay byte-stable for the corpus harness. */
  ciMode: boolean;
  /** The deprecated `--json` alias. */
  json?: boolean;
  /** `-f, --format <format>`. Absent or 'text' means human-readable. */
  format?: string;
}

/**
 * Resolve the effective output format, mirroring the `--json`-is-an-alias
 * rule `secure` applies at its action site (`options.json ? 'json' :
 * (options.format || 'text')`). Unknown values are returned as given: they
 * are rejected downstream, and treating an unrecognised format as text would
 * put the trailer back into whatever a future writer emits.
 */
export function resolveOutputFormat(opts: { json?: boolean; format?: string }): string {
  if (opts.json) return 'json';
  return opts.format || 'text';
}

/**
 * Whether the version footer may be printed for this invocation.
 *
 * Deliberately allow-list, not deny-list: only an explicitly textual render
 * qualifies. A new machine format added later is suppressed by default
 * rather than silently corrupted, which is the failure this function exists
 * to prevent.
 */
export function shouldPrintVersionFooter(ctx: VersionFooterContext): boolean {
  if (!VERSION_FOOTER_COMMANDS.has(ctx.command)) return false;
  if (ctx.ciMode) return false;
  return resolveOutputFormat(ctx) === 'text';
}

/**
 * Whether anything has been written to `stream` since this was called (#648).
 *
 * The footer is registered on 'exit' so it survives the `process.exit(1)` a
 * scan with findings ends on. A pre-work refusal (`secure -b bogus`,
 * `secure -l L9`, `secure --fail-below 200`) exits the same way before any
 * report is rendered, so the footer was the only line on stdout: a trailer
 * under no report, in the stream a script captures. The footer closes a
 * report, so it follows only a run that wrote one to the stream.
 */
export function watchStreamWrites(stream: NodeJS.WritableStream): () => boolean {
  let wrote = false;
  const write = stream.write;
  stream.write = function (this: unknown, ...args: unknown[]): boolean {
    const chunk = args[0] as { length?: number } | null | undefined;
    if (chunk !== null && chunk !== undefined && chunk.length !== 0) wrote = true;
    return (write as (...a: unknown[]) => boolean).apply(this, args);
  } as typeof stream.write;
  return () => wrote;
}
