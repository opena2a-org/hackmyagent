/**
 * #1111 — a name that is not a command is refused with or without `--help`.
 *
 * `hackmyagent nosuchcommand` ended with the usage exit code and
 * `error: unknown command 'nosuchcommand'` on stderr. The same line with
 * `--help` or `-h` printed the top-level help on stdout and exited 0, because
 * the help flag was answered before the name was looked at. A script that
 * mistyped a command name and asked for its help read a success.
 *
 * This suite spawns the built CLI. The first test is the changed behavior;
 * the control cells after it hold each form that keeps what it did before:
 * `--help` alone, a known command or alias with `--help`, the bare program,
 * and an empty first argument, which names no command a user typed.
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
  const r = spawnSync(process.execPath, [BUILT_CLI, ...args], {
    encoding: 'utf8',
    timeout: 120_000,
    cwd: home,
    env,
  });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

const TOP_LEVEL_USAGE = /^Usage: hackmyagent \[options\] \[command\]$/m;

beforeAll(() => {
  assertDistFresh();
  // Removed when this file finishes, by the afterAll vitest.setup.ts registers.
  home = tempDir('hma-1111-');
}, 120_000);

describe('an unknown command is refused whether or not help is asked for (#1111)', () => {
  it('an unknown command with --help is refused with the usage exit code', () => {
    const plain = run(['nosuchcommand']);
    expect(plain.status, plain.stderr).toBe(EXIT_USAGE);
    expect(plain.stderr).toContain("error: unknown command 'nosuchcommand'");
    expect(plain.stdout).toBe('');

    for (const line of [
      ['nosuchcommand', '--help'],
      ['nosuchcommand', '-h'],
      ['--help', 'nosuchcommand'],
      ['nosuchcommand', 'extra', '--help'],
    ]) {
      const r = run(line);
      const typed = line.join(' ');
      expect(r.status, `${typed}\n${r.stdout}${r.stderr}`).toBe(EXIT_USAGE);
      // The same message, on stderr, as the run without the flag.
      expect(r.stderr, typed).toBe(plain.stderr);
      // The top-level help is not printed.
      expect(r.stdout, typed).toBe('');
    }
  }, 180_000);

  it('a mistyped command with --help carries the same suggestion as without it', () => {
    const plain = run(['secur']);
    expect(plain.status, plain.stderr).toBe(EXIT_USAGE);
    expect(plain.stderr).toContain('(Did you mean secure?)');

    const r = run(['secur', '--help']);
    expect(r.status, `${r.stdout}${r.stderr}`).toBe(EXIT_USAGE);
    expect(r.stderr).toBe(plain.stderr);
    expect(r.stdout).toBe('');
  }, 180_000);

  it('control: --help and -h alone print the top-level help and exit 0', () => {
    for (const flag of ['--help', '-h']) {
      const r = run([flag]);
      expect(r.status, `${flag}\n${r.stderr}`).toBe(0);
      expect(r.stdout, flag).toMatch(TOP_LEVEL_USAGE);
      expect(r.stderr, flag).not.toContain('unknown command');
    }
  }, 180_000);

  it('control: a known command with --help or -h prints that command\'s help and exits 0', () => {
    for (const flag of ['--help', '-h']) {
      const r = run(['secure', flag]);
      expect(r.status, `secure ${flag}\n${r.stderr}`).toBe(0);
      expect(r.stdout, flag).toMatch(/^Usage: hackmyagent secure /m);
      expect(r.stderr, flag).not.toContain('unknown command');
    }
  }, 180_000);

  it('control: an alias of a command with --help prints that command\'s help and exits 0', () => {
    const r = run(['analm', '--help']);
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toMatch(/^Usage: hackmyagent nanomind\|analm /m);
    expect(r.stderr).not.toContain('unknown command');
  }, 180_000);

  it('control: the bare program prints the top-level help and exits 0', () => {
    const r = run([]);
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toMatch(TOP_LEVEL_USAGE);
    expect(r.stderr).not.toContain('unknown command');
  }, 180_000);

  it('control: an empty first argument with --help still prints the top-level help and exits 0', () => {
    const r = run(['', '--help']);
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toMatch(TOP_LEVEL_USAGE);
    expect(r.stderr).not.toContain('unknown command');
  }, 180_000);

  it('control: a help flag after a -- separator is an argument, and the name is refused as before', () => {
    const r = run(['nosuchcommand', '--', '--help']);
    expect(r.status, `${r.stdout}${r.stderr}`).toBe(EXIT_USAGE);
    expect(r.stderr).toContain("error: unknown command 'nosuchcommand'");
    expect(r.stdout).toBe('');
  }, 180_000);
});
