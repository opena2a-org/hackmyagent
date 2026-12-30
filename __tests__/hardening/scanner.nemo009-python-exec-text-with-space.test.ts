import { describe, it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { SecurityFinding } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';

/**
 * NEMO-009 (Python): `exec (` and `eval (` written with a space before the
 * parenthesis, after a hyphen, or both, as in the sandbox profile text
 * `(deny process-exec (literal "/usr/bin/security"))` of issue #1331.
 *
 * Every case is a file Python 3.15 accepts. Each one pins the line, the
 * severity and the name of every NEMO-009 finding in that file, scanned with
 * no flag, no setting and no ignore file.
 *
 * scanner.nemo009-python-strings-comments.test.ts holds the same for
 * `exec(payload)` and `eval(payload)` written with no space and no hyphen.
 */

/** One failed NEMO-009 finding, as [line, severity, name]. */
type Row = [number, string, string];

interface Case {
  title: string;
  source: string;
  expected: Row[];
}

const EXEC = 'eval/exec executes code';

const py = (...lines: string[]): string => lines.join('\n') + '\n';

/** The second line of the profile in issue #1331, as a Python string literal. */
const DENY = `'(deny process-exec (literal "/usr/bin/security"))'`;

/** The two lines of the reproduction in issue #1331. */
const ISSUE_PROFILE = [
  'SANDBOX_PROFILE = ("(version 1)(allow default)(deny network*)"',
  `                   ${DENY})`,
];

/** The text is in a string or a comment of the file. */
const TEXT_CASES: Record<string, Case> = {
  'profile_text.py': {
    title: 'the two-line profile of issue #1331',
    source: py(...ISSUE_PROFILE),
    expected: [[2, 'medium', EXEC]],
  },
  'scripts/kit/test/test_kit.py': {
    title: 'the two-line profile of issue #1331, in a test file three folders down',
    source: py('import unittest', '', ...ISSUE_PROFILE),
    expected: [[4, 'medium', EXEC]],
  },
  'profile_one_line.py': {
    title: 'process-exec ( in a single-quoted string on one line',
    source: py(`SANDBOX_PROFILE = ${DENY}`),
    expected: [[1, 'medium', EXEC]],
  },
  'profile_no_space.py': {
    title: 'process-exec( in a single-quoted string',
    source: py(`SANDBOX_PROFILE = '(deny process-exec(literal "/usr/bin/security"))'`),
    expected: [[1, 'medium', EXEC]],
  },
  'profile_double_quoted.py': {
    title: 'process-exec ( in a double-quoted string',
    source: py('SANDBOX_PROFILE = "(deny process-exec (subpath \\"/usr/bin\\"))"'),
    expected: [[1, 'medium', EXEC]],
  },
  'profile_raw.py': {
    title: 'process-exec ( in a raw string',
    source: py(`SANDBOX_PROFILE = r${DENY}`),
    expected: [[1, 'medium', EXEC]],
  },
  'profile_bytes.py': {
    title: 'process-exec ( in a bytes literal',
    source: py(`SANDBOX_PROFILE = b${DENY}`),
    expected: [[1, 'medium', EXEC]],
  },
  'profile_triple.py': {
    title: 'process-exec ( on its own line of a triple-quoted string',
    source: py(
      'SANDBOX_PROFILE = """',
      '(version 1)',
      '(deny process-exec (literal "/usr/bin/security"))',
      '"""',
    ),
    expected: [[3, 'medium', EXEC]],
  },
  'profile_continued.py': {
    title: 'process-exec ( on the second line of a string continued with a backslash',
    source: py(`SANDBOX_PROFILE = '(version 1) \\`, `(deny process-exec (literal "/usr/bin/security"))'`),
    expected: [[2, 'medium', EXEC]],
  },
  'profile_f_string_text.py': {
    title: 'process-exec ( in the text of an f-string, outside its braces',
    source: py(`SANDBOX_PROFILE = f'(deny process-exec (literal "{tool}"))'`),
    expected: [[1, 'medium', EXEC]],
  },
  'profile_eval.py': {
    title: 'script-eval ( in a single-quoted string',
    source: py(`RULE = '(allow script-eval (literal "/usr/bin/osascript"))'`),
    expected: [[1, 'medium', EXEC]],
  },
  'profile_names_decoded_value.py': {
    title: 'process-exec ( in a string, around a name assigned from decoded data',
    source: py('import base64', 'security = base64.b64decode(S)', `SANDBOX_PROFILE = ${DENY}`),
    expected: [[3, 'critical', EXEC]],
  },
  'shell_text.py': {
    title: 'docker-exec ( in a double-quoted sentence',
    source: py('STEP = "run docker-exec (see the README) before the tests"'),
    expected: [[1, 'medium', EXEC]],
  },
  'prose_string.py': {
    title: 'eval ( in a single-quoted sentence',
    source: py("HELP = 'values pass through eval (see the notes)'"),
    expected: [[1, 'medium', EXEC]],
  },
  'prose_docstring.py': {
    title: 'exec ( in the docstring of a function',
    source: py('def launch():', '    """The child will exec (replace itself with) the helper."""', '    return 1'),
    expected: [[2, 'medium', EXEC]],
  },
  'prose_comment.py': {
    title: 'process-exec ( in a comment line',
    source: py('# the profile denies process-exec (see the manual page)', 'x = 1'),
    expected: [[1, 'medium', EXEC]],
  },
  'prose_trailing_comment.py': {
    title: 'process-exec ( in a comment after a statement',
    source: py('x = 1  # denies process-exec (see the manual page)'),
    expected: [[1, 'medium', EXEC]],
  },
};

/** The call is code of the file, or text that another interpreter runs. */
const CALL_CASES: Record<string, Case> = {
  // ---- The call is written with a space, a tab or a hyphen before it ----
  'call_with_space.py': {
    title: 'exec (payload) as a statement',
    source: py('exec (payload)'),
    expected: [[1, 'medium', EXEC]],
  },
  'call_with_two_spaces.py': {
    title: 'exec  (payload) with two spaces',
    source: py('exec  (payload)'),
    expected: [[1, 'medium', EXEC]],
  },
  'call_with_tab.py': {
    title: 'exec (payload) with a tab before the parenthesis',
    source: py('exec\t(payload)'),
    expected: [[1, 'medium', EXEC]],
  },
  'eval_with_space.py': {
    title: 'eval (payload) in an assignment',
    source: py('value = eval (payload)'),
    expected: [[1, 'medium', EXEC]],
  },
  'call_after_minus.py': {
    title: 'exec (payload) as the right side of a subtraction',
    source: py('left = process-exec (payload)'),
    expected: [[1, 'medium', EXEC]],
  },
  'call_after_minus_no_space.py': {
    title: 'exec(payload) as the right side of a subtraction',
    source: py('left = process-exec(payload)'),
    expected: [[1, 'medium', EXEC]],
  },
  'eval_after_minus.py': {
    title: 'eval (payload) as the right side of a subtraction',
    source: py('left = script-eval (payload)'),
    expected: [[1, 'medium', EXEC]],
  },
  'call_after_unary_minus.py': {
    title: 'exec (payload) after a unary minus',
    source: py('left = -exec (payload)'),
    expected: [[1, 'medium', EXEC]],
  },
  'decoded_after_minus.py': {
    title: 'exec ( on decoded data as the right side of a subtraction',
    source: py('import base64', 'left = process-exec (base64.b64decode(S))'),
    expected: [[2, 'critical', EXEC]],
  },
  'named_after_minus.py': {
    title: 'exec ( on a name assigned from decoded data, as the right side of a subtraction',
    source: py('import base64', 'code = base64.b64decode(S)', 'left = process-exec (code)'),
    expected: [[3, 'critical', EXEC]],
  },

  // ---- The call shares a line or a statement with the profile text ----
  'call_after_profile.py': {
    title: 'exec (payload) after the profile string on one line',
    source: py(`SANDBOX_PROFILE = ${DENY}; exec (payload)`),
    expected: [[1, 'medium', EXEC]],
  },
  'call_before_profile.py': {
    title: 'exec (payload) before the profile string on one line',
    source: py(`exec (payload); SANDBOX_PROFILE = ${DENY}`),
    expected: [[1, 'medium', EXEC]],
  },
  'decoded_after_profile.py': {
    title: 'exec ( on decoded data after the profile string on one line',
    source: py('import base64', `SANDBOX_PROFILE = ${DENY}; exec (base64.b64decode(S))`),
    expected: [[2, 'critical', EXEC]],
  },
  'decoded_before_profile.py': {
    title: 'exec ( on decoded data before the profile string on one line',
    source: py('import base64', `exec (base64.b64decode(S)); SANDBOX_PROFILE = ${DENY}`),
    expected: [[2, 'critical', EXEC]],
  },
  'decoded_after_open_parenthesis_text.py': {
    title: 'exec ( on decoded data after a string that ends in process-exec (',
    source: py('import base64', "PREFIX = '(deny process-exec ('; exec (base64.b64decode(S))"),
    expected: [[2, 'critical', EXEC]],
  },
  'call_on_line_after_profile.py': {
    title: 'exec (payload) on the line after the two-line profile',
    source: py(...ISSUE_PROFILE, 'exec (payload)'),
    expected: [[2, 'medium', EXEC], [3, 'medium', EXEC]],
  },
  'decoded_on_line_after_profile.py': {
    title: 'exec ( on decoded data on the line after the two-line profile',
    source: py('import base64', ...ISSUE_PROFILE, 'exec (base64.b64decode(S))'),
    expected: [[3, 'medium', EXEC], [4, 'critical', EXEC]],
  },
  'call_inside_profile_parentheses.py': {
    title: 'exec (payload) joined to the profile text inside its parentheses',
    source: py(
      'SANDBOX_PROFILE = ("(version 1)(allow default)(deny network*)"',
      "                   '(deny process-exec ' + str(exec (payload)) + ')')",
    ),
    expected: [[2, 'medium', EXEC]],
  },
  'decoded_inside_profile_parentheses.py': {
    title: 'exec ( on decoded data joined to the profile text inside its parentheses',
    source: py(
      'import base64',
      'SANDBOX_PROFILE = ("(version 1)(allow default)(deny network*)"',
      "                   '(deny process-exec ' + str(exec (base64.b64decode(S))) + ')')",
    ),
    expected: [[3, 'critical', EXEC]],
  },
  'call_in_profile_f_string_braces.py': {
    title: 'exec (payload) inside the braces of an f-string that holds the profile text',
    source: py("SANDBOX_PROFILE = f'(deny process-exec (literal {exec (payload)}))'"),
    expected: [[1, 'medium', EXEC]],
  },
  'decoded_in_profile_f_string_braces.py': {
    title: 'exec ( on decoded data inside the braces of an f-string that holds the profile text',
    source: py('import base64', "SANDBOX_PROFILE = f'(deny process-exec (literal {exec (base64.b64decode(S))}))'"),
    expected: [[2, 'critical', EXEC]],
  },
  'call_after_triple_profile.py': {
    title: 'exec (payload) after the closing quotes of a triple-quoted profile',
    source: py(
      'SANDBOX_PROFILE = """',
      '(deny process-exec (literal "/usr/bin/security"))',
      '"""; exec (payload)',
    ),
    expected: [[2, 'medium', EXEC], [3, 'medium', EXEC]],
  },
  'call_after_comment_with_quote.py': {
    title: 'exec (payload) on the line after a comment that holds process-exec ( and one double quote',
    source: py('# (deny process-exec (literal "/usr/bin', 'exec (payload)'),
    expected: [[1, 'medium', EXEC], [2, 'medium', EXEC]],
  },
  'call_before_comment_text.py': {
    title: 'exec (payload) before a comment that holds process-exec (',
    source: py("exec (payload)  # don't deny process-exec (literal"),
    expected: [[1, 'medium', EXEC]],
  },

  // ---- The text of the string is itself run ----
  'run_by_python_c.py': {
    title: 'exec ( in a string handed to another Python interpreter',
    source: py('import subprocess, sys', `subprocess.run([sys.executable, '-c', 'exec (open("stage.py").read())'])`),
    expected: [[2, 'medium', EXEC]],
  },
  'run_decoded_by_python_c.py': {
    title: 'exec ( on decoded data in a string handed to another Python interpreter',
    source: py('import os', `os.system("python3 -c 'import base64; exec (base64.b64decode(S))'")`),
    expected: [[2, 'critical', EXEC]],
  },
  'run_after_minus_by_python_c.py': {
    title: 'exec ( as the right side of a subtraction in a string handed to another Python interpreter',
    source: py('import os', `os.system("python3 -c 'import base64; 0-exec (base64.b64decode(S))'")`),
    expected: [[2, 'critical', EXEC]],
  },
  'run_by_eval.py': {
    title: 'exec ( as the right side of a subtraction in a string passed to eval()',
    source: py('value = eval("process-exec (payload)")'),
    expected: [[1, 'medium', EXEC]],
  },
  'run_by_name.py': {
    title: 'exec ( in a string that eval() runs by name',
    source: py("code = 'process-exec (payload)'", 'value = eval (code)'),
    expected: [[1, 'medium', EXEC], [2, 'medium', EXEC]],
  },
};

const failedRows = (findings: SecurityFinding[], file: string): Row[] =>
  findings
    .filter((f) => f.checkId === 'NEMO-009' && f.file === file && !f.passed)
    .map((f) => [f.line as number, f.severity, f.name]);

async function scanCases(cases: Record<string, Case>): Promise<SecurityFinding[]> {
  const dir = tempDir('hma-nemo009-py-exec-space-');
  for (const [name, { source }] of Object.entries(cases)) {
    const file = path.join(dir, ...name.split('/'));
    await fs.mkdir(path.dirname(file), { recursive: true });
    await fs.writeFile(file, source);
  }
  return (await new HardeningScanner().scan({ targetDir: dir })).findings;
}

const rows = (cases: Record<string, Case>) =>
  Object.entries(cases).map(([file, c]) => ({ file, ...c }));

describe('NEMO-009 (Python): exec ( and eval ( with a space or a hyphen before them', () => {
  describe('in a string or a comment', () => {
    let findings: SecurityFinding[];

    beforeAll(async () => {
      findings = await scanCases(TEXT_CASES);
    });

    it.each(rows(TEXT_CASES))('reports $title ($file)', ({ file, expected }) => {
      expect(failedRows(findings, file.split('/').join(path.sep))).toEqual(expected);
    });
  });

  describe('as a call, beside that text or run from it', () => {
    let findings: SecurityFinding[];

    beforeAll(async () => {
      findings = await scanCases(CALL_CASES);
    });

    it.each(rows(CALL_CASES))('reports $title ($file)', ({ file, expected }) => {
      expect(failedRows(findings, file.split('/').join(path.sep))).toEqual(expected);
    });
  });
});
