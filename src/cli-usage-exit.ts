/**
 * Commander ends a run it cannot parse with exit 1, which is also the code a
 * scan uses for "critical or high findings". A CI job reading the exit code
 * could not tell a mistyped flag from a finding. This Command subclass keeps
 * Commander's message and help hint and changes only the exit code of a
 * parse error to EXIT_USAGE.
 *
 * Subcommands made with `.command()` are built by `createCommand`, so every
 * subcommand of a program built from this class is one too.
 */
import { Command } from 'commander';
import { EXIT_USAGE } from './check/verdict';

/** The error codes Commander raises when the command line itself is wrong. */
export const USAGE_ERROR_CODES: ReadonlySet<string> = new Set([
  'commander.unknownOption',
  'commander.unknownCommand',
  'commander.missingArgument',
  'commander.optionMissingArgument',
  'commander.missingMandatoryOptionValue',
  'commander.conflictingOption',
  'commander.excessArguments',
  'commander.invalidArgument',
]);

export class UsageExitCommand extends Command {
  createCommand(name?: string): Command {
    return new UsageExitCommand(name);
  }

  error(message: string, errorOptions?: { code?: string; exitCode?: number }): never {
    const code = errorOptions?.code;
    if (code !== undefined && USAGE_ERROR_CODES.has(code)) {
      return super.error(message, { ...errorOptions, exitCode: EXIT_USAGE });
    }
    return super.error(message, errorOptions);
  }
}

/** Commander reads a token as an option when it starts with a dash and has more after it. */
function isOptionToken(token: string): boolean {
  return token.length > 1 && token.startsWith('-');
}

function isHelpFlag(token: string): boolean {
  return token === '--help' || token === '-h';
}

/**
 * A name that is not a command, typed with `--help` or `-h` (#1111).
 *
 * Commander answers the help flag before it looks at the command name, so
 * `hackmyagent nosuchcommand --help` printed the top-level help and exited 0
 * while `hackmyagent nosuchcommand` was refused with EXIT_USAGE. A script that
 * mistyped a command name and asked for its help read a success.
 *
 * `args` is the command line after the script path. When its first operand
 * names no registered command or alias and a help flag is on the line, this
 * returns the line to parse in its place: everything up to and including that
 * name, with the help flags removed. Commander then refuses the name with the
 * message, the suggestion and the exit code of the run without the help flag.
 * Otherwise it returns undefined and the line is parsed as typed.
 *
 * Only tokens before a `--` separator count, as flags or as the name. An empty
 * first operand names nothing a user typed and is left to Commander, as is
 * `help`, the command Commander adds itself.
 */
export function unknownCommandLineWithoutHelp(program: Command, args: readonly string[]): string[] | undefined {
  const separator = args.indexOf('--');
  const tokens = separator === -1 ? args : args.slice(0, separator);
  if (!tokens.some(isHelpFlag)) return undefined;
  const at = tokens.findIndex(token => !isOptionToken(token));
  if (at === -1) return undefined;
  const name = tokens[at];
  if (name === '' || name === 'help') return undefined;
  const registered = program.commands.some(
    command => command.name() === name || command.aliases().includes(name),
  );
  if (registered) return undefined;
  return tokens.slice(0, at + 1).filter(token => !isHelpFlag(token));
}
