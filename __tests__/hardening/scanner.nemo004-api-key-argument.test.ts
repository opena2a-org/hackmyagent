import { describe, it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { SecurityFinding } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';

/**
 * NEMO-004: an API key value that reaches a command line after `--api-key`.
 *
 * In every case the value itself becomes an argument: a template literal
 * interpolates it, or a shell expands the parameter in the text it is given.
 * Each case pins the line and the severity of every NEMO-004 finding in its
 * file, scanned with no flag, no setting and no ignore file.
 */

interface Case {
  title: string;
  source: string;
  /** Every failed NEMO-004 finding in the file, as [line, severity]. */
  expected: Array<[number, string]>;
}

const src = (...lines: string[]): string => lines.join('\n') + '\n';

const CASES: Record<string, Case> = {
  // ---- A template literal interpolates the key ----
  'src/plain.ts': {
    title: 'a template literal passed to execSync',
    source: src('execSync(`tool --api-key ${key}`);'),
    expected: [[1, 'high']],
  },
  'src/plain.js': {
    title: 'the same line in a JavaScript file',
    source: src('execSync(`tool --api-key ${key}`);'),
    expected: [[1, 'high']],
  },
  'src/equals.ts': {
    title: 'the --api-key=value form',
    source: src('execSync(`tool --api-key=${key}`);'),
    expected: [[1, 'high']],
  },
  'src/by-name.ts': {
    title: 'a template literal assigned to a name that execSync runs',
    source: src('const cmd = `tool --api-key ${key}`;', 'execSync(cmd);'),
    expected: [[1, 'high']],
  },
  'src/upper-case-name.ts': {
    title: 'an interpolated variable named like an environment variable',
    source: src('execSync(`tool --api-key ${AIM_API_KEY}`);'),
    expected: [[1, 'high']],
  },
  'src/conditional.ts': {
    title: 'an interpolated conditional expression with a message in it',
    source: src('execSync(`tool --api-key ${KEY ?KEY:"set KEY to your key"}`);'),
    expected: [[1, 'high']],
  },
  'src/argument-list.ts': {
    title: 'the flag in a quoted string and the key in a template literal beside it',
    source: src("spawn('tool', ['--api-key', `${key}`]);"),
    expected: [[1, 'high']],
  },
  'src/concatenated.ts': {
    title: 'the flag in a quoted string joined to a template literal',
    source: src("execSync('tool --api-key ' + `${key}`);"),
    expected: [[1, 'high']],
  },

  // ---- Quote characters share the template literal with the key ----
  'src/single-quoted-value.ts': {
    title: 'single quotes around the interpolation',
    source: src("execSync(`tool --api-key '${key}'`);"),
    expected: [[1, 'high']],
  },
  'src/double-quoted-value.ts': {
    title: 'double quotes around the interpolation',
    source: src('execSync(`tool --api-key "${key}"`);'),
    expected: [[1, 'high']],
  },
  'src/quoted-command.ts': {
    title: 'a quoted inner command around the flag and the interpolation',
    source: src("execSync(`sh -c 'tool --api-key ${key}'`);"),
    expected: [[1, 'high']],
  },
  'src/apostrophe-in-template.ts': {
    title: 'an apostrophe in the template literal before the flag',
    source: src("execSync(`echo it's on; tool --api-key ${key}`);"),
    expected: [[1, 'high']],
  },
  'src/escaped-backtick.ts': {
    title: 'an escaped backtick in the template literal before the flag',
    source: src('execSync(`echo \\` "; tool --api-key ${key}`);'),
    expected: [[1, 'high']],
  },
  'src/nested-template.ts': {
    title: 'a template literal inside the braces of another',
    source: src('execSync(`tool ${on ? `--api-key ${key}` : ""}`);'),
    expected: [[1, 'high']],
  },

  // ---- Quote characters come before the template literal ----
  'src/after-string.ts': {
    title: 'a quoted string that holds a backtick earlier on the line',
    source: src("log('a ` b'); execSync(`tool --api-key ${key}`);"),
    expected: [[1, 'high']],
  },
  'src/after-escaped-quote.ts': {
    title: 'a quoted string with an escaped quote earlier on the line',
    source: src("log('it\\'s'); execSync(`tool --api-key ${key}`);"),
    expected: [[1, 'high']],
  },
  'src/after-escaped-backslash.ts': {
    title: 'a quoted string that ends in an escaped backslash earlier on the line',
    source: src("log('a\\\\'); execSync(`tool --api-key ${key}`);"),
    expected: [[1, 'high']],
  },
  'src/after-regex.ts': {
    title: 'a regular expression that holds one quote earlier on the line',
    source: src("s = s.replace(/'/g, ''); execSync(`tool --api-key ${key}`);"),
    expected: [[1, 'high']],
  },
  'src/after-block-comment.ts': {
    title: 'a block comment with an apostrophe earlier on the line',
    source: src("/* don't */ execSync(`tool --api-key ${key}`);"),
    expected: [[1, 'high']],
  },
  'src/after-line-comment.ts': {
    title: 'a comment with a backtick on the line above',
    source: src('// a ` in a comment', 'execSync(`tool --api-key ${key}`);'),
    expected: [[2, 'high']],
  },
  'src/after-continued-string.ts': {
    title: 'the end of a string continued from the line above',
    source: src("log('a \\", "b'); execSync(`tool --api-key ${key}`);"),
    expected: [[2, 'high']],
  },

  // ---- A parameter reference in a quoted string shares the line ----
  'src/reference-before.ts': {
    title: 'a quoted parameter reference before the interpolation',
    source: src("log('tool --api-key ${KEY:?set KEY}'); execSync(`tool --api-key ${key}`);"),
    expected: [[1, 'high']],
  },
  'src/reference-after.ts': {
    title: 'a quoted parameter reference after the interpolation',
    source: src("execSync(`tool --api-key ${key}`); log('tool --api-key ${KEY:?set KEY}');"),
    expected: [[1, 'high']],
  },

  // ---- The template literal spans lines ----
  'src/continuation-line.ts': {
    title: 'a line of a template literal that holds no backtick',
    source: src('execSync(`tool \\', '  --api-key ${key} \\', '  --verbose`);'),
    expected: [[2, 'high']],
  },
  'src/continuation-line-quoted.ts': {
    title: 'a quoted interpolation on a line that holds no backtick',
    source: src('execSync(`tool \\', "  '--api-key ${key}' \\", '  --verbose`);'),
    expected: [[2, 'high']],
  },
  'src/closing-line.ts': {
    title: 'the line that closes the template literal',
    source: src('execSync(`tool \\', '  "--api-key ${key}"`);'),
    expected: [[2, 'high']],
  },

  // ---- A shell expands the parameter in the text it is given ----
  'src/shell-single-quoted.ts': {
    title: 'a parameter in a single-quoted command that execSync runs',
    source: src("execSync('tool --api-key ${API_KEY}');"),
    expected: [[1, 'high']],
  },
  'src/shell-double-quoted.ts': {
    title: 'a parameter in a double-quoted command that execSync runs',
    source: src('execSync("tool --api-key ${API_KEY}");'),
    expected: [[1, 'high']],
  },
  'src/shell-required.ts': {
    title: 'a parameter with a message for the unset case in a command that execSync runs',
    source: src("execSync('tool --api-key \"${API_KEY:?set API_KEY}\"');"),
    expected: [[1, 'high']],
  },
  'src/shell-escaped.ts': {
    title: 'an escaped parameter in a template literal that execSync runs',
    source: src('execSync(`tool --api-key \\${API_KEY}`);'),
    expected: [[1, 'high']],
  },
  'src/shell-spawn.ts': {
    title: 'a parameter in a quoted command that spawn hands to sh -c',
    source: src("spawn('sh', ['-c', 'tool --api-key ${API_KEY}']);"),
    expected: [[1, 'high']],
  },
  'src/shell-call-above.ts': {
    title: 'a parameter in a quoted command on the line below its execSync call',
    source: src('execSync(', "  'tool --api-key ${API_KEY}',", ');'),
    expected: [[2, 'high']],
  },
  'src/shell-by-name.ts': {
    title: 'a parameter in a quoted command that execSync runs by name',
    source: src("const cmd = 'tool --api-key ${API_KEY}';", 'execSync(cmd);'),
    expected: [[1, 'high']],
  },
  'src/shell.py': {
    title: 'a parameter in a quoted command that Python runs with shell=True',
    source: src("subprocess.run('tool --api-key ${API_KEY}', shell=True)"),
    expected: [[1, 'high']],
  },
  'src/shell_f_string.py': {
    title: 'a parameter in an f-string that Python runs with os.system',
    source: src('os.system(f"{tool} --api-key ${{API_KEY}}")'),
    expected: [[1, 'high']],
  },

  // ---- Words and paths around the call ----
  'src/marker-comment.ts': {
    title: 'a comment beside the call that calls it an example',
    source: src('execSync(`tool --api-key ${key}`); // example, not a real key'),
    expected: [[1, 'high']],
  },
  'src/assertion-words.ts': {
    title: 'an assertion around the command that execSync runs',
    source: src('expect(execSync(`tool --api-key ${key}`)).toContain("ok");'),
    expected: [[1, 'high']],
  },
  'src/cli.test.ts': {
    title: 'a file named as a test',
    source: src('execSync(`tool --api-key ${key}`);'),
    expected: [[1, 'high']],
  },
  'docs/example.ts': {
    title: 'a file in a docs folder',
    source: src('execSync(`tool --api-key ${key}`);'),
    expected: [[1, 'high']],
  },
};

describe('NEMO-004: an API key value passed after --api-key', () => {
  let findings: SecurityFinding[];

  beforeAll(async () => {
    const dir = tempDir('hma-nemo004-');
    for (const [name, { source }] of Object.entries(CASES)) {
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
