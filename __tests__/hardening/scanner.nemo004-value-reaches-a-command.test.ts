import { describe, it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { SecurityFinding } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';

/**
 * NEMO-004: a value that reaches a command line after `--token` or `--api-key`.
 *
 * scanner.nemo004-api-key-argument.test.ts holds the `--api-key` findings
 * whose value is called `key`. This file holds the rest of what the check
 * reports today for a credential on a command line:
 *
 *   - a token after `--token`, in the forms the `--api-key` cases cover;
 *   - a value under a name its author chose, on the line of the call;
 *   - a command or an argument list built on one line and run on another;
 *   - a call that starts the process under another name;
 *   - the same lines beside a comment, under a name, or in a file or a folder
 *     that calls them something else.
 *
 * In every case the value itself becomes an argument of a process. Each case
 * pins the line and the severity of every NEMO-004 finding in its file,
 * scanned with no flag, no setting and no ignore file.
 */

interface Case {
  title: string;
  source: string;
  /** Every failed NEMO-004 finding in the file, as [line, severity]. */
  expected: Array<[number, string]>;
}

const src = (...lines: string[]): string => lines.join('\n') + '\n';

const CASES: Record<string, Case> = {
  // ---- A token after --token ----
  'src/token-plain.ts': {
    title: 'a token in a template literal passed to execSync',
    source: src('execSync(`tool --token ${token}`);'),
    expected: [[1, 'high']],
  },
  'src/token-plain.js': {
    title: 'the same line in a JavaScript file',
    source: src('execSync(`tool --token ${token}`);'),
    expected: [[1, 'high']],
  },
  'src/token-equals.ts': {
    title: 'the --token=value form',
    source: src('execSync(`tool --token=${token}`);'),
    expected: [[1, 'high']],
  },
  'src/token-by-name.ts': {
    title: 'a token in a template literal assigned to a name that execSync runs',
    source: src('const cmd = `tool --token ${token}`;', 'execSync(cmd);'),
    expected: [[1, 'high']],
  },
  'src/token-upper-case-name.ts': {
    title: 'an interpolated token named like an environment variable',
    source: src('execSync(`tool --token ${AIM_TOKEN}`);'),
    expected: [[1, 'high']],
  },
  'src/token-argument-list.ts': {
    title: '--token in a quoted string and the token in a template literal beside it',
    source: src("spawn('tool', ['--token', `${token}`]);"),
    expected: [[1, 'high']],
  },
  'src/token-concatenated.ts': {
    title: '--token in a quoted string joined to a template literal',
    source: src("execSync('tool --token ' + `${token}`);"),
    expected: [[1, 'high']],
  },
  'src/token-single-quoted-value.ts': {
    title: 'single quotes around the interpolated token',
    source: src("execSync(`tool --token '${token}'`);"),
    expected: [[1, 'high']],
  },
  'src/token-double-quoted-value.ts': {
    title: 'double quotes around the interpolated token',
    source: src('execSync(`tool --token "${token}"`);'),
    expected: [[1, 'high']],
  },
  'src/token-nested-template.ts': {
    title: '--token in a template literal inside the braces of another',
    source: src('execSync(`tool ${on ? `--token ${token}` : ""}`);'),
    expected: [[1, 'high']],
  },
  'src/token-continuation-line.ts': {
    title: '--token on a line of a template literal that holds no backtick',
    source: src('execSync(`tool \\', '  --token ${token} \\', '  --verbose`);'),
    expected: [[2, 'high']],
  },
  'src/token-closing-line.ts': {
    title: '--token on the line that closes the template literal',
    source: src('execSync(`tool \\', '  "--token ${token}"`);'),
    expected: [[2, 'high']],
  },
  'src/token-shell-single-quoted.ts': {
    title: 'a token parameter in a single-quoted command that execSync runs',
    source: src("execSync('tool --token ${TOKEN}');"),
    expected: [[1, 'high']],
  },
  'src/token-shell-required.ts': {
    title: 'a token parameter with a message for the unset case',
    source: src("execSync('tool --token \"${TOKEN:?set TOKEN}\"');"),
    expected: [[1, 'high']],
  },
  'src/token-shell-escaped.ts': {
    title: 'an escaped token parameter in a template literal that execSync runs',
    source: src('execSync(`tool --token \\${TOKEN}`);'),
    expected: [[1, 'high']],
  },
  'src/token-shell-spawn.ts': {
    title: 'a token parameter in a quoted command that spawn hands to sh -c',
    source: src("spawn('sh', ['-c', 'tool --token ${TOKEN}']);"),
    expected: [[1, 'high']],
  },
  'src/token_shell.py': {
    title: 'a token parameter in a quoted command that Python runs with shell=True',
    source: src("subprocess.run('tool --token ${TOKEN}', shell=True)"),
    expected: [[1, 'high']],
  },
  'src/token_f_string.py': {
    title: 'a token parameter in an f-string that Python runs with os.system',
    source: src('os.system(f"{tool} --token ${{TOKEN}}")'),
    expected: [[1, 'high']],
  },

  // ---- A value under a name its author chose, on the line of the call ----
  'src/name-short-api-key.ts': {
    title: 'a one-letter value after --api-key in execSync',
    source: src('execSync(`tool --api-key ${v}`);'),
    expected: [[1, 'high']],
  },
  'src/name-short-token.ts': {
    title: 'a one-letter value after --token in execSync',
    source: src('execSync(`tool --token ${v}`);'),
    expected: [[1, 'high']],
  },
  'src/name-exec.ts': {
    title: 'a value called value after --api-key in exec',
    source: src('exec(`tool --api-key ${value}`, done);'),
    expected: [[1, 'high']],
  },
  'src/name-exec-file.ts': {
    title: 'a value called value after --token in the argument list of execFile',
    source: src("execFile('tool', ['--token', `${value}`], done);"),
    expected: [[1, 'high']],
  },
  'src/name-exec-file-sync.ts': {
    title: 'a property called auth after --api-key= in the argument list of execFileSync',
    source: src("execFileSync('tool', [`--api-key=${cfg.auth}`]);"),
    expected: [[1, 'high']],
  },
  'src/name-spawn.ts': {
    title: 'a property called credential after --api-key in the argument list of spawn',
    source: src("spawn('tool', ['--api-key', `${opts.credential}`]);"),
    expected: [[1, 'high']],
  },
  'src/name-spawn-sync.ts': {
    title: 'an environment variable called AIM_AUTH after --token in spawnSync',
    source: src('spawnSync(`tool --token ${process.env.AIM_AUTH}`, { shell: true });'),
    expected: [[1, 'high']],
  },
  'src/name-environment.ts': {
    title: 'an environment variable called AIM_AUTH after --api-key in execSync',
    source: src('execSync(`tool --api-key ${process.env.AIM_AUTH}`);'),
    expected: [[1, 'high']],
  },
  'src/name-call.ts': {
    title: 'the result of a call after --token in execSync',
    source: src('execSync(`tool --token ${readValue()}`);'),
    expected: [[1, 'high']],
  },
  'src/name-index.ts': {
    title: 'an element of a list after --api-key in execSync',
    source: src('execSync(`tool --api-key ${argv[2]}`);'),
    expected: [[1, 'high']],
  },
  'src/name-password.ts': {
    title: 'a value called password after --token in execSync',
    source: src('execSync(`tool --token ${password}`);'),
    expected: [[1, 'high']],
  },
  'src/name-shell-parameter.ts': {
    title: 'a shell parameter called AIM_AUTH after --api-key in execSync',
    source: src("execSync('tool --api-key ${AIM_AUTH}');"),
    expected: [[1, 'high']],
  },
  'src/name_shell_parameter.py': {
    title: 'a shell parameter called AIM_AUTH after --api-key in subprocess.run',
    source: src("subprocess.run('tool --api-key ${AIM_AUTH}', shell=True)"),
    expected: [[1, 'high']],
  },

  // ---- Built on one line, run on another ----
  'src/apart-by-name-api-key.ts': {
    title: 'a command with --api-key and a one-letter value, run by name on the next line',
    source: src('const cmd = `tool --api-key ${v}`;', 'execSync(cmd);'),
    expected: [[1, 'high']],
  },
  'src/apart-by-name-token.ts': {
    title: 'a command with --token and a one-letter value, run by name on the next line',
    source: src('const cmd = `tool --token ${v}`;', 'execSync(cmd);'),
    expected: [[1, 'high']],
  },
  'src/apart-call-above.ts': {
    title: 'a command with --token on the line below its execSync call',
    source: src('execSync(', '  `tool --token ${v}`,', ');'),
    expected: [[2, 'high']],
  },
  'src/apart-continuation-line.ts': {
    title: '--api-key and a one-letter value on a later line of the command',
    source: src('execSync(`tool \\', '  --api-key ${v} \\', '  --verbose`);'),
    expected: [[2, 'high']],
  },
  'src/apart-argument-list.ts': {
    title: 'an argument list with --api-key that spawn takes by name',
    source: src("const args = ['--api-key', `${v}`];", "spawn('tool', args);"),
    expected: [[1, 'high']],
  },
  'src/apart-argument-list-lines.ts': {
    title: '--api-key on its own line of the argument list of spawn',
    source: src("spawn('tool', [", "  '--api-key', `${v}`,", ']);'),
    expected: [[2, 'high']],
  },
  'src/apart-push.ts': {
    title: '--token pushed onto an argument list that execFileSync takes by name',
    source: src("const args = ['run'];", "args.push('--token', `${v}`);", "execFileSync('tool', args);"),
    expected: [[2, 'high']],
  },
  'src/apart-returned.ts': {
    title: 'a command with --token returned by a function whose result execSync runs',
    source: src('function command(v) {', '  return `tool --token ${v}`;', '}', 'execSync(command(value));'),
    expected: [[2, 'high']],
  },
  'src/apart-exported.ts': {
    title: 'a command with --api-key built in one file and run in another',
    source: src('export const command = (v: string) => `tool --api-key ${v}`;'),
    expected: [[1, 'high']],
  },
  'src/apart-shell-by-name.ts': {
    title: 'a quoted command with a parameter called AIM_AUTH, run by name on the next line',
    source: src("const cmd = 'tool --api-key ${AIM_AUTH}';", 'execSync(cmd);'),
    expected: [[1, 'high']],
  },
  'src/apart_template.py': {
    title: 'a Python string template with --token, run on the next line',
    source: src("cmd = Template('tool --token ${v}').substitute(v=value)", 'subprocess.run(cmd, shell=True)'),
    expected: [[1, 'high']],
  },
  'src/apart_shell.py': {
    title: 'a Python command with a parameter called AIM_AUTH, run on the next line',
    source: src("cmd = 'tool --api-key ${AIM_AUTH}'", 'os.system(cmd)'),
    expected: [[1, 'high']],
  },

  // ---- A call that starts the process under another name ----
  'src/alias-import.ts': {
    title: 'execSync imported under another name',
    source: src("import { execSync as run } from 'node:child_process';", 'run(`tool --api-key ${v}`);'),
    expected: [[2, 'high']],
  },
  'src/alias-assigned.ts': {
    title: 'execSync assigned to another name',
    source: src("const run = require('child_process').execSync;", 'run(`tool --token ${v}`);'),
    expected: [[2, 'high']],
  },
  'src/alias-wrapper.ts': {
    title: 'a function of the file that hands its argument to execSync',
    source: src('function sh(c) { return execSync(c); }', 'sh(`tool --api-key ${v}`);'),
    expected: [[2, 'high']],
  },
  'src/alias-execa.ts': {
    title: 'a command run by execa',
    source: src("import { execa } from 'execa';", 'await execa(`tool --token ${v}`, { shell: true });'),
    expected: [[2, 'high']],
  },
  'src/alias-zx.ts': {
    title: 'a command run by the $ of zx',
    source: src("import { $ } from 'zx';", 'await $`tool --api-key ${v}`;'),
    expected: [[2, 'high']],
  },
  'src/alias_import.py': {
    title: 'os.system imported under another name in Python',
    source: src('from os import system as run', "run('tool --token ${AIM_AUTH}')"),
    expected: [[2, 'high']],
  },

  // ---- Words and paths around the command ----
  'src/words-comment.ts': {
    title: 'a comment beside the call that calls the value a label',
    source: src('execSync(`tool --token ${v}`); // v is a label here, not a credential'),
    expected: [[1, 'high']],
  },
  'src/words-comment-apart.ts': {
    title: 'a comment beside the command that calls it help text',
    source: src('const cmd = `tool --api-key ${v}`; // help text only', 'execSync(cmd);'),
    expected: [[1, 'high']],
  },
  'src/words-label-name.ts': {
    title: 'a command held under the name label',
    source: src('const label = `tool --api-key ${v}`;', 'execSync(label);'),
    expected: [[1, 'high']],
  },
  'src/words-help-name.ts': {
    title: 'a command held under the name helpText with a value called server',
    source: src('const helpText = `tool --token ${server}`;', 'execSync(helpText);'),
    expected: [[1, 'high']],
  },
  'src/words-assertion.ts': {
    title: 'an assertion around the call that runs the command',
    source: src('const cmd = `tool --token ${v}`;', 'expect(execSync(cmd)).toContain("ok");'),
    expected: [[1, 'high']],
  },
  'src/names.test.ts': {
    title: 'a file named as a test',
    source: src('const cmd = `tool --token ${v}`;', 'execSync(cmd);'),
    expected: [[1, 'high']],
  },
  'docs/names.ts': {
    title: 'a file in a docs folder',
    source: src('const cmd = `tool --api-key ${v}`;', 'execSync(cmd);'),
    expected: [[1, 'high']],
  },
};

/** Files a case refers to. Nothing is asserted about them. */
const BESIDE: Record<string, string> = {
  'src/apart-runner.ts': src("import { command } from './apart-exported';", 'execSync(command(value));'),
};

describe('NEMO-004: a value passed after --token or --api-key', () => {
  let findings: SecurityFinding[];

  beforeAll(async () => {
    const dir = tempDir('hma-nemo004-names-');
    const files: Array<[string, string]> = [
      ...Object.entries(CASES).map(([name, c]): [string, string] => [name, c.source]),
      ...Object.entries(BESIDE),
    ];
    for (const [name, source] of files) {
      const file = path.join(dir, name);
      await fs.mkdir(path.dirname(file), { recursive: true });
      await fs.writeFile(file, source);
    }
    findings = (await new HardeningScanner().scan({ targetDir: dir })).findings;
  });

  it.each(Object.entries(CASES).map(([file, c]) => ({ file, ...c })))(
    'reports $title ($file)',
    ({ file, expected }) => {
      const reported = findings
        .filter((f) => f.checkId === 'NEMO-004' && f.file === file && !f.passed)
        .map((f) => [f.line, f.severity]);
      expect(reported).toEqual(expected);
    },
  );
});
