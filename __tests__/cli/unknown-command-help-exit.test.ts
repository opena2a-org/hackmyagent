/**
 * #1111 — a help flag beside a command name that does not exist is a usage
 * error, not a successful help run.
 *
 * `hackmyagent nosuchcommand` was refused with the usage exit code, but
 * `hackmyagent nosuchcommand --help` printed the whole top-level help and
 * exited 0: Commander answers the help flag before it looks at the command
 * name. A script that asked for the help of a command read success for a
 * command that is not there, and one that passed an unset variable as the
 * name (`hackmyagent "$CMD" --help`) read the same.
 *
 * The rule pinned here: when the first operand is not a command, an alias or
 * `help`, the line is refused exactly as it is without the help flag: the
 * same text on stderr, nothing on stdout, EXIT_USAGE. The empty string is an
 * operand like any other. The forms that answer with help stay as they were,
 * and each has a control cell below: `--help` or `-h` alone, `help` as the
 * first argument, `<known command> --help`, and the program with no argument.
 *
 * Every cell spawns the built CLI, as a user's shell does.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { EXIT_USAGE } from '../../src/check/verdict';

let home: string;

function run(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    NO_COLOR: '1',
    OPENA2A_TELEMETRY: 'off',
    HOME: home,
  };
  delete env.APPDATA;
  delete env.HMA_CLI_PREFIX;
  delete env.HMA_COMMUNITY_SECRET;
  const r = spawnSync(process.execPath, [BUILT_CLI, ...args], {
    encoding: 'utf8',
    timeout: 120_000,
    maxBuffer: 16 * 1024 * 1024,
    cwd: home,
    env,
  });
  return { status: r.status, stdout: String(r.stdout ?? ''), stderr: String(r.stderr ?? '') };
}

/** The top-level help, as `--help` alone prints it. */
let topLevelHelp: string;

beforeAll(() => {
  assertDistFresh();
  // Removed when this file finishes, by the afterAll vitest.setup.ts registers.
  home = tempDir('hma-1111-unknown-help-');
  const r = run(['--help']);
  expect(r.status, r.stderr).toBe(0);
  topLevelHelp = r.stdout;
  expect(topLevelHelp).toMatch(/^Usage:\s+hackmyagent \[options\] \[command\]/m);
  expect(topLevelHelp).toMatch(/^Commands:$/m);
}, 120_000);

/**
 * `args` holds a help flag and a first operand that is not a command. The run
 * is refused as `withoutHelp` is: same stderr, same exit code, empty stdout.
 */
function expectRefusedLikeWithoutHelp(args: string[], withoutHelp: string[], name: string): void {
  const plain = run(withoutHelp);
  expect(plain.status, plain.stderr).toBe(EXIT_USAGE);
  expect(plain.stdout).toBe('');
  expect(plain.stderr).toContain(`error: unknown command '${name}'`);

  const withHelp = run(args);
  expect(withHelp.stderr).toBe(plain.stderr);
  expect(withHelp.stdout).toBe('');
  expect(withHelp.status).toBe(EXIT_USAGE);
}

describe('a help flag beside an unknown command (#1111)', () => {
  it('an unknown command with --help is refused with the usage exit code', () => {
    expectRefusedLikeWithoutHelp(['nosuchcommand', '--help'], ['nosuchcommand'], 'nosuchcommand');
  }, 180_000);

  it('an unknown command with -h is refused the same way', () => {
    expectRefusedLikeWithoutHelp(['nosuchcommand', '-h'], ['nosuchcommand'], 'nosuchcommand');
  }, 180_000);

  it('an empty first argument with --help is refused as it is without the flag', () => {
    expectRefusedLikeWithoutHelp(['', '--help'], [''], '');
    expectRefusedLikeWithoutHelp(['', '-h'], [''], '');
  }, 180_000);

  it('the help flag ahead of the unknown command changes nothing', () => {
    expectRefusedLikeWithoutHelp(['--help', 'nosuchcommand'], ['nosuchcommand'], 'nosuchcommand');
    expectRefusedLikeWithoutHelp(['-h', ''], [''], '');
  }, 180_000);

  it('a near miss keeps its suggestion, and an argument after the name does not hide it', () => {
    expectRefusedLikeWithoutHelp(['secur', '--help'], ['secur'], 'secur');
    expect(run(['secur', '--help']).stderr).toContain('(Did you mean secure?)');
    expectRefusedLikeWithoutHelp(['nosuchcommand', 'secure', '--help'], ['nosuchcommand', 'secure'], 'nosuchcommand');
  }, 180_000);
});

describe('the forms that answer with help are unchanged (#1111)', () => {
  it('--help alone and -h alone print the top-level help and exit 0', () => {
    for (const flag of ['--help', '-h']) {
      const r = run([flag]);
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout).toBe(topLevelHelp);
      expect(r.stderr).not.toContain('unknown command');
    }
  }, 180_000);

  it('help as the first argument prints the top-level help and exits 0', () => {
    const r = run(['help']);
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toBe(topLevelHelp);
    expect(r.stderr).not.toContain('unknown command');

    // `help <known command>` is that command's help, as `<known command> --help` is.
    const forCommand = run(['help', 'secure']);
    expect(forCommand.status, forCommand.stderr).toBe(0);
    expect(forCommand.stdout).toBe(run(['secure', '--help']).stdout);
  }, 180_000);

  it('a known command with --help or -h prints that command\'s help and exits 0', () => {
    for (const flag of ['--help', '-h']) {
      const r = run(['secure', flag]);
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout).toMatch(/^Usage:\s+hackmyagent secure /m);
      expect(r.stdout).not.toBe(topLevelHelp);
      expect(r.stderr).not.toContain('unknown command');
    }
  }, 180_000);

  it('an alias of a command with --help prints the help of the command it names', () => {
    // `analm` is the registered alias of `nanomind`.
    const r = run(['analm', '--help']);
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toMatch(/^Usage:\s+hackmyagent nanomind\|analm /m);
    expect(r.stdout).toBe(run(['nanomind', '--help']).stdout);
    expect(r.stderr).not.toContain('unknown command');
  }, 180_000);

  it('the help flag ahead of a known command prints the top-level help and exits 0', () => {
    const r = run(['--help', 'secure']);
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toBe(topLevelHelp);
    expect(r.stderr).not.toContain('unknown command');
  }, 180_000);

  it('the program with no argument prints the top-level help and exits 0', () => {
    const r = run([]);
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toBe(topLevelHelp);
    expect(r.stderr).not.toContain('unknown command');
  }, 180_000);
});
