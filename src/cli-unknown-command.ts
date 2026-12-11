/**
 * #1111 — what the CLI does with a first word that names no top-level command.
 *
 * Commander answers `hackmyagent <unknown> --help` with the program's own help
 * and exit 0, because it honours the help flag before it looks at the command
 * name. Its "Did you mean" for an unknown name is drawn from the top-level
 * names only, so `hackmyagent setup` was answered with `secure`, while the
 * command that exists is `hackmyagent nanomind setup`.
 *
 * `planUnknownCommand` is read once, after every command is registered and
 * before Commander parses:
 *
 *  - a name that is a subcommand of a top-level command is refused, naming the
 *    full path that runs it (`nanomind setup`);
 *  - any other unknown name followed by `-h` or `--help` has the help flag
 *    removed, so Commander's own unknown-command error and exit 1 apply;
 *  - everything else is left to Commander.
 */
import type { Command } from 'commander';

export type UnknownCommandPlan =
  | { kind: 'none' }
  | { kind: 'refuse'; message: string }
  | { kind: 'strip-help'; argv: string[] };

const HELP_FLAGS = new Set(['-h', '--help']);

function names(cmd: Command): string[] {
  return [cmd.name(), ...cmd.aliases()];
}

/**
 * The plan for `argv` (the full `process.argv`, node and script first).
 * Only a first word that is not an option is read as a command name: a
 * program option before it (`-h foo`) keeps Commander's handling.
 */
export function planUnknownCommand(program: Command, argv: readonly string[]): UnknownCommandPlan {
  const args = argv.slice(2);
  const name = args[0];
  // An empty word is left to Commander too, which answers `'' --help` with the program help.
  if (!name || name.startsWith('-')) return { kind: 'none' };
  // `help` is Commander's implicit help command, which `commands` does not list.
  if (name === 'help' || program.commands.some(c => names(c).includes(name))) return { kind: 'none' };

  const paths: string[] = [];
  for (const parent of program.commands) {
    for (const sub of parent.commands) {
      if (names(sub).includes(name)) paths.push(`${parent.name()} ${sub.name()}`);
    }
  }
  if (paths.length > 0) {
    const suggestion = paths.length === 1 ? paths[0] : `one of ${paths.join(', ')}`;
    return { kind: 'refuse', message: `error: unknown command '${name}'\n(Did you mean ${suggestion}?)` };
  }

  const separator = args.indexOf('--');
  const optionEnd = separator === -1 ? args.length : separator;
  if (!args.slice(1, optionEnd).some(a => HELP_FLAGS.has(a))) return { kind: 'none' };
  const kept = args.filter((a, i) => i === 0 || i >= optionEnd || !HELP_FLAGS.has(a));
  return { kind: 'strip-help', argv: [...argv.slice(0, 2), ...kept] };
}
