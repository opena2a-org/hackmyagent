import { describe, it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { SecurityFinding } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';

/**
 * NEMO-009 (Python): eval() and exec() calls in files that also hold
 * triple-quoted strings.
 *
 * Every case is a file Python 3.14 accepts. Each one pins the line and the severity
 * of every NEMO-009 finding in that file, scanned with no flag, no setting and
 * no ignore file.
 */

interface Case {
  title: string;
  source: string;
  /** Every failed NEMO-009 finding in the file, as [line, severity]. */
  expected: Array<[number, string]>;
}

const py = (...lines: string[]): string => lines.join('\n') + '\n';

const CASES: Record<string, Case> = {
  // ---- The call is code, and quote characters come before it ----
  'plain.py': {
    title: 'a plain exec(payload) line',
    source: py('exec(payload)'),
    expected: [[1, 'medium']],
  },
  'after_docstring.py': {
    title: 'exec(payload) after a docstring that spans lines',
    source: py('"""', 'Some text.', '"""', 'exec(payload)'),
    expected: [[4, 'medium']],
  },
  'one_line_string.py': {
    title: 'exec(payload) after a one-line string that holds three double quotes',
    source: py(`q = '"""'`, 'exec(payload)'),
    expected: [[2, 'medium']],
  },
  'one_line_string_single.py': {
    title: 'exec(payload) after a one-line string that holds three single quotes',
    source: py(`q = "'''"`, 'exec(payload)'),
    expected: [[2, 'medium']],
  },
  'one_line_string_escaped_quote.py': {
    title: 'exec(payload) after a one-line string with an escaped quote and three double quotes',
    source: py(`q = 'it\\'s """'`, 'exec(payload)'),
    expected: [[2, 'medium']],
  },
  'one_line_string_escaped_backslash.py': {
    title: 'exec(payload) after a string that ends in an escaped backslash, then a comment',
    source: py(`q = 'a\\\\' # """`, 'exec(payload)'),
    expected: [[2, 'medium']],
  },
  'continued_string.py': {
    title: 'exec(payload) after a one-line string continued with a backslash at the line end',
    source: py(`q = 'a \\`, `"""'`, 'exec(payload)'),
    expected: [[3, 'medium']],
  },
  'comment.py': {
    title: 'exec(payload) after a comment that holds three double quotes',
    source: py('# """', 'exec(payload)'),
    expected: [[2, 'medium']],
  },
  'comment_carriage_return.py': {
    title: 'exec(payload) after a comment that a lone carriage return ends',
    source: '# note\r"""\nSome text.\n"""\nexec(payload)\n',
    expected: [[4, 'medium']],
  },
  'crlf.py': {
    title: 'exec(payload) after a docstring in a file with CRLF line ends',
    source: '"""\r\nSome text.\r\n"""\r\nexec(payload)\r\n',
    expected: [[4, 'medium']],
  },
  'one_line_triple.py': {
    title: 'exec(payload) after a triple-quoted string that opens and closes on one line',
    source: py('q = """text"""', 'exec(payload)'),
    expected: [[2, 'medium']],
  },
  'other_quote_inside.py': {
    title: 'exec(payload) after a triple-quoted string that holds the other triple quote',
    source: py('q = """', "'''", '"""', 'exec(payload)'),
    expected: [[4, 'medium']],
  },
  'escaped_quote_inside.py': {
    title: 'exec(payload) after a triple-quoted string that holds an escaped quote',
    source: py('q = """', '\\"""', '"""', 'exec(payload)'),
    expected: [[4, 'medium']],
  },
  'raw_string.py': {
    title: 'exec(payload) after a raw triple-quoted string',
    source: py('q = r"""', 'a\\d', '"""', 'exec(payload)'),
    expected: [[4, 'medium']],
  },
  'between_strings.py': {
    title: 'exec(payload) between two triple-quoted strings',
    source: py('a = """', 'x', '"""', 'exec(payload)', 'b = """', 'y', '"""'),
    expected: [[4, 'medium']],
  },

  // ---- The call shares a line with an opening or a closing quote ----
  'closing_line.py': {
    title: '; exec(payload) on the line that closes a triple-quoted string',
    source: py('q = """', 'text', '"""; exec(payload)'),
    expected: [[3, 'medium']],
  },
  'opening_line.py': {
    title: 'exec(payload); on the line that opens a triple-quoted string',
    source: py('exec(payload); q = """', 'text', '"""'),
    expected: [[1, 'medium']],
  },
  'close_and_reopen.py': {
    title: 'exec(payload) on a line that closes one triple-quoted string and opens another',
    source: py('q = """', 'text', '"""; exec(payload); r = """', 'text', '"""'),
    expected: [[3, 'medium']],
  },

  // ---- The call is inside the braces of a string that runs them ----
  'f_string.py': {
    title: 'exec( inside the braces of a triple-quoted f-string',
    source: py('q = f"""', '{exec(payload)}', '"""'),
    expected: [[2, 'medium']],
  },
  'f_string_upper.py': {
    title: 'exec( inside the braces of a triple-quoted F-string',
    source: py("q = F'''", '{exec(payload)}', "'''"),
    expected: [[2, 'medium']],
  },
  'f_string_raw.py': {
    title: 'exec( inside the braces of a triple-quoted rf-string',
    source: py('q = rf"""', '{exec(payload)}', '"""'),
    expected: [[2, 'medium']],
  },
  'f_string_raw_after.py': {
    title: 'exec( inside the braces of a triple-quoted fR-string',
    source: py('q = fR"""', '{exec(payload)}', '"""'),
    expected: [[2, 'medium']],
  },
  'f_string_decoded.py': {
    title: 'exec( on decoded data inside the braces of a triple-quoted f-string',
    source: py('import base64', 'q = f"""', '{exec(base64.b64decode(S))}', '"""'),
    expected: [[3, 'critical']],
  },
  // Python 3.12 lets an f-string reuse its own quotes inside the braces.
  'f_string_nested_quotes.py': {
    title: 'exec(payload) after a one-line f-string with a triple-quoted string in its braces',
    source: py('q = f"{"""a"""}"', 'exec(payload)'),
    expected: [[2, 'medium']],
  },
  'f_string_nested_multiline.py': {
    title: 'exec( in the braces of an f-string whose braces also hold a triple-quoted string',
    source: py('q = f"""', '{"""', 'a""" + str(', 'exec(payload))}', '"""'),
    expected: [[4, 'medium']],
  },
  // Python 3.14 template strings run the code in their braces too.
  't_string.py': {
    title: 'exec( inside the braces of a triple-quoted t-string',
    source: py('q = t"""', '{exec(payload)}', '"""'),
    expected: [[2, 'medium']],
  },

  // ---- The text of the string is itself run ----
  'string_run_directly.py': {
    title: 'exec( on decoded data in a triple-quoted string passed to exec()',
    source: py('exec("""', 'import base64', 'exec(base64.b64decode(S))', '""")'),
    expected: [[1, 'medium'], [3, 'critical']],
  },
  'string_run_by_name.py': {
    title: 'exec( on decoded data in a triple-quoted string that exec() runs by name',
    source: py('code = """', 'import base64', 'exec(base64.b64decode(S))', '"""', 'exec(code)'),
    expected: [[3, 'critical'], [5, 'medium']],
  },

  // ---- The other two Python tests of NEMO-009 ----
  'pickle_in_string.py': {
    title: 'pickle.load on a line of a triple-quoted string',
    source: py('q = """', 'pickle.load(fh)', '"""'),
    expected: [[2, 'critical']],
  },
  'yaml_in_string.py': {
    title: 'yaml.load( on a line of a triple-quoted string',
    source: py('q = """', 'yaml.load(fh)', '"""'),
    expected: [[2, 'high']],
  },
};

describe('NEMO-009 (Python): eval/exec in files that hold triple-quoted strings', () => {
  let findings: SecurityFinding[];

  beforeAll(async () => {
    const dir = tempDir('hma-nemo009-triple-');
    for (const [name, { source }] of Object.entries(CASES)) {
      await fs.writeFile(path.join(dir, name), source);
    }
    findings = (await new HardeningScanner().scan({ targetDir: dir })).findings;
  });

  it.each(Object.entries(CASES).map(([file, c]) => ({ file, ...c })))(
    'reports $title ($file)',
    ({ file, expected }) => {
      const reported = findings
        .filter((f) => f.checkId === 'NEMO-009' && f.file === file && !f.passed)
        .map((f) => [f.line, f.severity]);
      expect(reported).toEqual(expected);
    },
  );
});
