/**
 * Commander ends a run it cannot parse with exit 1, which is also the code a
 * scan uses for "critical or high findings". A CI job reading the exit code
 * could not tell a mistyped flag from a finding. This Command subclass keeps
 * Commander's message and help hint and changes only the exit code of a
 * parse error to EXIT_USAGE.
 *
 * Subcommands made with `.command()` are built by `createCommand`, so every
 * subcommand of a program built from this class is one too.
 *
 * The same class refuses a help flag beside an unknown command (#1111).
 * Commander answers `--help` before it looks at the command name, so
 * `hackmyagent nosuchcommand --help` printed the top-level help and exited 0
 * while `hackmyagent nosuchcommand` was refused. A script that passes an
 * unset variable as the command name (`hackmyagent "$CMD" --help`) read the
 * same success. The program now takes the help flag out of such a line
 * before Commander acts on it, so Commander raises the unknown-command error
 * it raises without the flag.
 */
import { Command } from 'commander';
import type { ParseOptionsResult } from 'commander';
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

/** The help flags of every command; none of them is renamed in this CLI. */
const HELP_FLAGS: ReadonlySet<string> = new Set(['-h', '--help']);

/** The name of Commander's implicit `help [command]` command. */
const HELP_COMMAND = 'help';

function isHelpFlag(arg: string): boolean {
  return HELP_FLAGS.has(arg);
}

/** True when `name` is a command of `program` or one of their aliases. */
function isRegisteredCommand(program: Command, name: string): boolean {
  return program.commands.some(c => c.name() === name || c.aliases().includes(name));
}

/**
 * What Commander is to act on when a help flag stands beside a first operand
 * that is not a command: the same split without the help flags, which
 * Commander refuses as an unknown command. Any other line is returned as it
 * came: no help flag, no operand (`--help` alone), a registered command or
 * alias, `help`, or an unknown option ahead of the first operand.
 *
 * `parsed` is Commander's own split of the line. An argument that is not an
 * option lands in `operands` until the first unknown option, and in `unknown`
 * after it; the help flag is an unknown option to this split. So the first
 * operand is `operands[0]`, or with a help flag ahead of it (`--help name`)
 * the first entry of `unknown` after the leading help flags.
 */
export function withoutHelpForUnknownCommand(program: Command, parsed: ParseOptionsResult): ParseOptionsResult {
  const { operands, unknown } = parsed;
  if (!unknown.some(isHelpFlag)) return parsed;

  let first: string | undefined;
  let rest: string[];
  if (operands.length > 0) {
    first = operands[0];
    rest = unknown;
  } else {
    let i = 0;
    while (i < unknown.length && isHelpFlag(unknown[i])) i++;
    // Nothing ahead of the help flag was an operand, so a `--` here is the
    // separator and the argument after it is an operand whatever it starts
    // with. Without the separator, a dash starts an option this program does
    // not know: that line is an unknown option's, not an unknown command's.
    if (unknown[i] === '--') i++;
    else if (unknown[i] !== undefined && unknown[i].length > 1 && unknown[i].startsWith('-')) return parsed;
    first = unknown[i];
    rest = unknown.slice(i + 1);
  }

  if (first === undefined || first === HELP_COMMAND || isRegisteredCommand(program, first)) return parsed;
  return operands.length > 0
    ? { operands, unknown: rest.filter(a => !isHelpFlag(a)) }
    : { operands: [first], unknown: rest.filter(a => !isHelpFlag(a)) };
}

export class UsageExitCommand extends Command {
  createCommand(name?: string): Command {
    return new UsageExitCommand(name);
  }

  /**
   * Only the program itself: the first operand of a subcommand's line is its
   * argument, not a command name. The program has subcommands and neither an
   * action nor a default command of its own, so a first operand that is not a
   * command has no other reading than a mistyped one.
   */
  parseOptions(argv: string[]): ParseOptionsResult {
    const parsed = super.parseOptions(argv);
    if (this.parent !== null || this.commands.length === 0) return parsed;
    return withoutHelpForUnknownCommand(this, parsed);
  }

  error(message: string, errorOptions?: { code?: string; exitCode?: number }): never {
    const code = errorOptions?.code;
    if (code !== undefined && USAGE_ERROR_CODES.has(code)) {
      return super.error(message, { ...errorOptions, exitCode: EXIT_USAGE });
    }
    return super.error(message, errorOptions);
  }
}
