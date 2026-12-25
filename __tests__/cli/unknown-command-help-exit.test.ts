/**
 * #1111 — an unknown command is refused with or without the help flag.
 *
 * `hackmyagent nosuchcommand --help` printed the top-level help and exited 0,
 * because the help flag was answered before the unknown command was refused.
 * A script that probed for a command this way read "it exists". The empty
 * argument (an unset variable in a script) is an unknown command too.
 *
 * Each refused form is compared with the run without the help flag, so the two
 * cannot drift apart. The control cells hold the forms that still print help.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { EXIT_USAGE } from '../../src/check/verdict';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

/** Printed by the top-level help only, never by a subcommand's help. */
const TOP_LEVEL_HELP = /Quick start:/;

let home: string;

function run(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    NO_COLOR: '1',
    OPENA2A_TELEMETRY: 'off',
    HOME: home,
    OPENA2A_HOME: home,
  };
  delete env.HMA_CLI_PREFIX;
  const r = spawnSync(process.execPath, [BUILT_CLI, ...args], {
    encoding: 'utf8',
    timeout: 120_000,
    cwd: home,
    env,
  });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

function expectRefusedAs(name: string, forms: string[][]): void {
  const plain = run([name]);
  expect(plain.status, plain.stderr).toBe(EXIT_USAGE);
  expect(plain.stderr).toContain(`error: unknown command '${name}'`);
  for (const args of forms) {
    const r = run(args);
    const form = JSON.stringify(args);
    expect(r.status, form).toBe(EXIT_USAGE);
    expect(r.stderr, form).toBe(plain.stderr);
    expect(r.stdout, form).toBe('');
  }
}

beforeAll(() => {
  assertDistFresh();
  home = tempDir('hma-1111-help-');
});

describe('the help flag and an unknown command (#1111)', () => {
  it('an unknown command with --help is refused with the usage exit code', () => {
    expectRefusedAs('nosuchcommand', [
      ['nosuchcommand', '--help'],
      ['nosuchcommand', '-h'],
      ['nosuchcommand', 'operand', '--no-such-option', '--help'],
      ['--help', 'nosuchcommand'],
    ]);
  }, 180_000);

  it('an empty first argument with --help is refused with the usage exit code', () => {
    expectRefusedAs('', [['', '--help'], ['', '-h'], ['--help', '']]);
  }, 180_000);

  it('control: --help alone prints the top-level help and exits 0', () => {
    for (const flag of ['--help', '-h']) {
      const r = run([flag]);
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout).toMatch(TOP_LEVEL_HELP);
      expect(r.stderr).toBe('');
    }
  }, 180_000);

  it('control: help as the first argument prints help and exits 0', () => {
    const bare = run(['help']);
    expect(bare.status, bare.stderr).toBe(0);
    expect(bare.stdout).toMatch(TOP_LEVEL_HELP);
    const named = run(['help', 'detect']);
    expect(named.status, named.stderr).toBe(0);
    expect(named.stdout).toMatch(/^Usage: hackmyagent detect /m);
  }, 180_000);

  it('control: a known command with --help prints the help of that command and exits 0', () => {
    for (const flag of ['--help', '-h']) {
      const r = run(['detect', flag]);
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout).toMatch(/^Usage: hackmyagent detect /m);
      expect(r.stdout).not.toMatch(TOP_LEVEL_HELP);
    }
  }, 180_000);

  it('control: an alias of a known command with --help prints the help of that command and exits 0', () => {
    const r = run(['analm', '--help']);
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toMatch(/^Usage: hackmyagent nanomind\|analm /m);
  }, 180_000);

  it('control: the bare program prints the top-level help and exits 0', () => {
    const r = run([]);
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toMatch(TOP_LEVEL_HELP);
  }, 180_000);
});
