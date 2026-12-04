/**
 * #1111 — the help and setup items of the fresh-install walkthrough.
 *
 * Measured before the fix, on the built CLI:
 *   - `hackmyagent bogus --help` and `hackmyagent status --help` printed the
 *     program's help and exited 0;
 *   - `hackmyagent setup` was answered `(Did you mean secure?)`; the command
 *     that exists is `hackmyagent nanomind setup`;
 *   - `hackmyagent --help` was 514 lines: the Commands list printed every
 *     command's full description, exit codes and examples included;
 *   - its example `attack --local  Red-team with 164 payloads` named the
 *     aggressive total, while `attack --local` sends 111 at the default
 *     intensity.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { Command } from 'commander';
import { planUnknownCommand } from '../../src/cli-unknown-command';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

function cli(args: string[]): { stdout: string; stderr: string; status: number | null } {
  const env: NodeJS.ProcessEnv = { ...process.env, HOME: tempDir('hma-1111-help-home-'), NO_COLOR: '1' };
  delete env.OPENA2A_TELEMETRY;
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', timeout: 120_000, env });
  return { stdout: r.stdout ?? '', stderr: r.stderr ?? '', status: r.status };
}

const ROOT_USAGE = 'Usage: hackmyagent [options] [command]';

describe('#1111 help and setup (built CLI)', { timeout: 300_000 }, () => {
  beforeAll(assertDistFresh);

  it('RED-ON-BASE: `setup` names `nanomind setup` and exits 1', () => {
    const r = cli(['setup']);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("error: unknown command 'setup'");
    expect(r.stderr).toContain('(Did you mean nanomind setup?)');
    expect(r.stderr).not.toContain('Did you mean secure');
  });

  it('RED-ON-BASE: `setup --help` and `status --help` are refused with the nanomind path, not the program help', () => {
    for (const name of ['setup', 'status']) {
      const r = cli([name, '--help']);
      expect(r.status, name).toBe(1);
      expect(r.stderr).toContain(`error: unknown command '${name}'`);
      expect(r.stderr).toContain(`(Did you mean nanomind ${name}?)`);
      expect(r.stdout).not.toContain(ROOT_USAGE);
    }
  });

  it('RED-ON-BASE: `<unknown> --help` and `<unknown> -h` exit 1 with the unknown-command error', () => {
    for (const flag of ['--help', '-h']) {
      const r = cli(['bogus', flag]);
      expect(r.status, flag).toBe(1);
      expect(r.stderr).toContain("error: unknown command 'bogus'");
      expect(r.stdout).not.toContain(ROOT_USAGE);
    }
  });

  it('help still works where a command exists', () => {
    const root = cli(['--help']);
    expect(root.status).toBe(0);
    expect(root.stdout).toContain(ROOT_USAGE);

    for (const args of [['secure', '--help'], ['help', 'secure']]) {
      const r = cli(args);
      expect(r.status, args.join(' ')).toBe(0);
      expect(r.stdout).toContain('Usage: hackmyagent secure');
      // The full description, exit codes included, is still on the command's own help.
      expect(r.stdout).toContain('Exit codes:');
    }

    const setup = cli(['nanomind', 'setup', '--help']);
    expect(setup.status).toBe(0);
    expect(setup.stdout).toContain('Usage: hackmyagent nanomind setup');
  });

  it('RED-ON-BASE: the Commands list of `--help` gives each command one short entry', () => {
    const help = cli(['--help']).stdout;
    const commands = help.slice(help.indexOf('\nCommands:\n'), help.indexOf('\nTelemetry:\n'));
    expect(commands.length).toBeGreaterThan(0);
    // Lines of the full descriptions are not in the list.
    expect(commands).not.toContain('Exit codes:');
    expect(commands).not.toContain('Examples:');
    expect(commands).not.toContain('$ hackmyagent');
    // Every line is a command entry or the wrapped tail of one.
    for (const line of commands.split('\n').slice(2).filter(l => l.trim().length > 0)) {
      expect(line, line).toMatch(/^ {2}\S| {38}\S/);
    }
    expect(commands).toMatch(/^ {2}check \[options\] <target> +Check a package, repo, skill or local$/m);
    expect(help.split('\n').length).toBeLessThan(120);
  });

  it('RED-ON-BASE: the `attack --local` example names the number of payloads `attack --local` sends', () => {
    const help = cli(['--help']).stdout;
    const example = /\$ hackmyagent attack --local +Generate (\d+) attack payloads \(default intensity\)/.exec(help);
    expect(example, 'no attack --local example line').not.toBeNull();

    const run = cli(['attack', '--local']);
    const sent = /Attacks: (\d+) sent/.exec(`${run.stdout}${run.stderr}`);
    expect(sent, `${run.stdout}${run.stderr}`).not.toBeNull();
    expect(example![1]).toBe(sent![1]);
  });
});

describe('#1111 planUnknownCommand', () => {
  function program(): Command {
    const p = new Command('hma');
    p.command('secure');
    const nano = p.command('nanomind').alias('analm');
    nano.command('setup');
    nano.command('status');
    const evalCmd = p.command('eval');
    evalCmd.command('status');
    return p;
  }
  const argv = (...args: string[]) => ['node', 'cli.js', ...args];

  it('leaves known commands, help and program options to Commander', () => {
    expect(planUnknownCommand(program(), argv())).toEqual({ kind: 'none' });
    expect(planUnknownCommand(program(), argv('secure', '--help'))).toEqual({ kind: 'none' });
    expect(planUnknownCommand(program(), argv('analm', 'setup', '--help'))).toEqual({ kind: 'none' });
    expect(planUnknownCommand(program(), argv('help', 'secure'))).toEqual({ kind: 'none' });
    expect(planUnknownCommand(program(), argv('-h', 'bogus'))).toEqual({ kind: 'none' });
    expect(planUnknownCommand(program(), argv('', '--help'))).toEqual({ kind: 'none' });
    expect(planUnknownCommand(program(), argv('bogus'))).toEqual({ kind: 'none' });
  });

  it('refuses a subcommand name with the path that runs it', () => {
    expect(planUnknownCommand(program(), argv('setup', '--help'))).toEqual({
      kind: 'refuse',
      message: "error: unknown command 'setup'\n(Did you mean nanomind setup?)",
    });
    expect(planUnknownCommand(program(), argv('status'))).toEqual({
      kind: 'refuse',
      message: "error: unknown command 'status'\n(Did you mean one of nanomind status, eval status?)",
    });
  });

  it('removes the help flags after an unknown name, and nothing after `--`', () => {
    expect(planUnknownCommand(program(), argv('bogus', '--help'))).toEqual({ kind: 'strip-help', argv: argv('bogus') });
    expect(planUnknownCommand(program(), argv('bogus', 'x', '-h', '--help'))).toEqual({ kind: 'strip-help', argv: argv('bogus', 'x') });
    expect(planUnknownCommand(program(), argv('bogus', '--', '--help'))).toEqual({ kind: 'none' });
    expect(planUnknownCommand(program(), argv('bogus', '-h', '--', '-h'))).toEqual({ kind: 'strip-help', argv: argv('bogus', '--', '-h') });
  });
});
