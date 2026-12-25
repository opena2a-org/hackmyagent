/**
 * Commander ends a run it cannot parse with exit 1, which is also the code a
 * scan uses for "critical or high findings". A CI job reading the exit code
 * could not tell a mistyped flag from a finding. This Command subclass keeps
 * Commander's message and help hint and changes only the exit code of a
 * parse error to EXIT_USAGE.
 *
 * Commander also answers the help flag before it refuses an unknown command,
 * so `nosuchcommand --help` printed the top-level help and exited 0. Here the
 * unknown command is refused first (#1111).
 *
 * Subcommands made with `.command()` are built by `createCommand`, so every
 * subcommand of a program built from this class is one too.
 */
import { Command, type ParseOptionsResult } from 'commander';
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

const isHelpFlag = (arg: string): boolean => arg === '--help' || arg === '-h';

export class UsageExitCommand extends Command {
  createCommand(name?: string): Command {
    return new UsageExitCommand(name);
  }

  /**
   * When the program's first operand names no command, the help flag is left
   * out of the result, so Commander refuses the operand exactly as it does
   * without the flag. An empty operand (`"$UNSET" --help` in a script) names
   * no command either. The operand may stand before or after the help flag.
   */
  parseOptions(argv: string[]): ParseOptionsResult {
    const parsed = super.parseOptions(argv);
    if (this.parent || this.commands.length === 0 || !parsed.unknown.some(isHelpFlag)) return parsed;

    let first: string | undefined = parsed.operands[0];
    if (first === undefined) {
      // `--help <operand>`: everything from the flag on is in `unknown`.
      const separator = parsed.unknown.indexOf('--');
      const withoutHelp = parsed.unknown.filter(
        (arg, i) => !isHelpFlag(arg) || (separator !== -1 && i > separator),
      );
      first = super.parseOptions(withoutHelp).operands[0];
    }
    if (first === undefined || first === 'help' || this.namesCommand(first)) return parsed;
    return { operands: [first], unknown: [] };
  }

  private namesCommand(name: string): boolean {
    return this.commands.some((c) => c.name() === name || c.aliases().includes(name));
  }

  error(message: string, errorOptions?: { code?: string; exitCode?: number }): never {
    const code = errorOptions?.code;
    if (code !== undefined && USAGE_ERROR_CODES.has(code)) {
      return super.error(message, { ...errorOptions, exitCode: EXIT_USAGE });
    }
    return super.error(message, errorOptions);
  }
}
