import { describe, it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { SecurityFinding } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';

/**
 * NEMO-009 (Python): pickle.load, yaml.load, eval() and exec() on lines that
 * also hold a comment or a string.
 *
 * Every case is a file Python 3.15 accepts. Each one pins the line, the
 * severity and the name of every NEMO-009 finding in that file, scanned with
 * no flag, no setting and no ignore file.
 */

/** One failed NEMO-009 finding, as [line, severity, name]. */
type Row = [number, string, string];

interface Call {
  /** The call as it is written in each context. */
  text: string;
  /** The same call with an argument that holds quotes and a `#`. */
  withStringArgument: string;
  severity: string;
  name: string;
}

const PICKLE = 'Unsafe deserialization: pickle.load';
const YAML = 'Unsafe deserialization: yaml.load without SafeLoader';
const EXEC = 'eval/exec executes code';

const CALLS: Record<string, Call> = {
  pickle: {
    text: 'pickle.load(fh)',
    withStringArgument: "pickle.load(open('a#b.pkl', 'rb'))",
    severity: 'critical',
    name: PICKLE,
  },
  yaml: {
    text: 'yaml.load(fh)',
    withStringArgument: "yaml.load(open('a#b.yml'))",
    severity: 'high',
    name: YAML,
  },
  exec: {
    text: 'exec(payload)',
    withStringArgument: "exec(open('a#b.py').read())",
    severity: 'medium',
    name: EXEC,
  },
  eval: {
    text: 'eval(payload)',
    withStringArgument: "eval(open('a#b.txt').read())",
    severity: 'medium',
    name: EXEC,
  },
};

interface Context {
  title: string;
  /** The file's text, given the call. */
  source: (call: Call) => string;
  /** The line the finding is reported on. */
  line: number;
}

const py = (...lines: string[]): string => lines.join('\n') + '\n';

const CONTEXTS: Record<string, Context> = {
  // ---- The call is written in a comment ----
  comment_line: {
    title: 'in a comment line',
    source: (c) => py(`# ${c.text}`),
    line: 1,
  },
  comment_indented: {
    title: 'in an indented comment line',
    source: (c) => py('def f():', `    # ${c.text}`, '    return 1'),
    line: 2,
  },
  comment_trailing: {
    title: 'in a comment after a statement',
    source: (c) => py(`x = 1  # ${c.text}`),
    line: 1,
  },
  comment_after_hash_string: {
    title: 'in a comment after a string that holds a hash',
    source: (c) => py(`s = '#'  # ${c.text}`),
    line: 1,
  },

  // ---- The call is written in a string ----
  string_single: {
    title: 'in a single-quoted string',
    source: (c) => py(`s = '${c.text}'`),
    line: 1,
  },
  string_double: {
    title: 'in a double-quoted string',
    source: (c) => py(`s = "${c.text}"`),
    line: 1,
  },
  string_raw: {
    title: 'in a raw string',
    source: (c) => py(`s = r'${c.text}'`),
    line: 1,
  },
  string_bytes: {
    title: 'in a bytes literal',
    source: (c) => py(`s = b'${c.text}'`),
    line: 1,
  },
  string_continued: {
    title: 'on the second line of a string continued with a backslash',
    source: (c) => py(`s = 'a \\`, `${c.text}'`),
    line: 2,
  },
  string_triple_one_line: {
    title: 'in a triple-quoted string that opens and closes on one line',
    source: (c) => py(`s = """${c.text}"""`),
    line: 1,
  },
  string_triple_single_one_line: {
    title: 'in a triple-single-quoted string that opens and closes on one line',
    source: (c) => py(`s = '''${c.text}'''`),
    line: 1,
  },
  string_triple_own_line: {
    title: 'on its own line of a triple-quoted string',
    source: (c) => py('s = """', c.text, '"""'),
    line: 2,
  },
  string_docstring: {
    title: 'in the docstring of a function',
    source: (c) => py('def f():', `    """Calls ${c.text} on the open file."""`, '    return 1'),
    line: 2,
  },

  // ---- The call is code, and a comment shares its line or comes before it ----
  code_then_comment: {
    title: 'as code before a comment',
    source: (c) => py(`${c.text}  # note`),
    line: 1,
  },
  code_then_comment_apostrophe: {
    title: 'as code before a comment that holds an apostrophe',
    source: (c) => py(`${c.text}  # don't`),
    line: 1,
  },
  code_after_comment_apostrophe: {
    title: 'as code on the line after a comment that holds an apostrophe',
    source: (c) => py("# don't", c.text),
    line: 2,
  },
  code_after_comment_double_quote: {
    title: 'as code on the line after a comment that holds a double quote',
    source: (c) => py('# 3" pipe', c.text),
    line: 2,
  },
  code_after_comment_backslash: {
    title: 'as code on the line after a comment that ends in a backslash',
    source: (c) => py('# note \\', c.text),
    line: 2,
  },
  code_after_comment_carriage_return: {
    title: 'as code after a comment that a lone carriage return ends',
    source: (c) => `# note\r${c.text}\n`,
    line: 1,
  },
  code_crlf: {
    title: 'as code before a comment in a file with CRLF line ends',
    source: (c) => `# note\r\n${c.text}  # note\r\n`,
    line: 2,
  },

  // ---- The call is code, and a string shares its line or comes before it ----
  code_after_hash_string: {
    title: 'as code after a single-quoted string that holds a hash',
    source: (c) => py(`s = '#'; ${c.text}`),
    line: 1,
  },
  code_after_hash_double_string: {
    title: 'as code after a double-quoted string that holds a hash',
    source: (c) => py(`s = "#"; ${c.text}`),
    line: 1,
  },
  code_after_apostrophe_string: {
    title: 'as code after a double-quoted string that holds an apostrophe',
    source: (c) => py(`s = "it's"; ${c.text}`),
    line: 1,
  },
  code_after_double_quote_string: {
    title: 'as code after a single-quoted string that holds a double quote',
    source: (c) => py(`s = '"'; ${c.text}`),
    line: 1,
  },
  code_after_escaped_quote: {
    title: 'as code after a string that holds an escaped quote',
    source: (c) => py(`s = 'it\\'s'; ${c.text}`),
    line: 1,
  },
  code_after_escaped_backslash: {
    title: 'as code after a string that ends in an escaped backslash',
    source: (c) => py(`s = 'a\\\\'; ${c.text}`),
    line: 1,
  },
  code_after_raw_string_backslash: {
    title: 'as code after a raw string that holds a backslash and a quote',
    source: (c) => py(`s = r'a\\'b'; ${c.text}`),
    line: 1,
  },
  code_after_triple_one_line: {
    title: 'as code after a triple-quoted string that opens and closes on one line',
    source: (c) => py(`s = """a"""; ${c.text}`),
    line: 1,
  },
  code_after_triple_with_hash: {
    title: 'as code after a triple-quoted string that holds a hash',
    source: (c) => py(`s = """ # """; ${c.text}`),
    line: 1,
  },
  code_after_string_of_three_quotes: {
    title: 'as code on the line after a one-line string that holds three double quotes',
    source: (c) => py(`s = '"""'`, c.text),
    line: 2,
  },
  code_after_docstring: {
    title: 'as code after the docstring of a function',
    source: (c) => py('def f(fh, payload):', '    """Read it."""', `    return ${c.text}`),
    line: 3,
  },
  code_after_continued_string: {
    title: 'as code on the line after a string continued with a backslash',
    source: (c) => py(`s = 'a \\`, `b'`, c.text),
    line: 3,
  },
  code_between_strings: {
    title: 'as code between two strings',
    source: (c) => py(`a = 'x'; ${c.text}; b = 'y'`),
    line: 1,
  },
  code_between_apostrophe_strings: {
    title: 'as code between two strings that each hold an apostrophe',
    source: (c) => py(`a = "'"; ${c.text}; b = "'"`),
    line: 1,
  },
  code_between_hash_strings: {
    title: 'as code between two strings that each hold a hash',
    source: (c) => py(`a = '#'; ${c.text}; b = '#'`),
    line: 1,
  },
  code_before_string: {
    title: 'as code before a string that holds an apostrophe and a hash',
    source: (c) => py(`${c.text}; s = "it's # here"`),
    line: 1,
  },
  code_with_string_argument: {
    title: 'as code whose argument holds quotes and a hash',
    source: (c) => py(c.withStringArgument),
    line: 1,
  },
  code_on_continuation_line: {
    title: 'as code on a line continued from the one before',
    source: (c) => py('x = \\', `    ${c.text}`),
    line: 2,
  },
  code_in_brackets_after_comment: {
    title: 'as code in brackets, on the line after a comment in the same brackets',
    source: (c) => py('x = [', "    'a',  # don't", `    ${c.text},`, ']'),
    line: 3,
  },

  // ---- The call is inside the braces of a string that runs them ----
  f_string_double: {
    title: 'inside the braces of a double-quoted f-string',
    source: (c) => py(`s = f"{${c.text}}"`),
    line: 1,
  },
  f_string_single: {
    title: 'inside the braces of a single-quoted f-string',
    source: (c) => py(`s = f'{${c.text}}'`),
    line: 1,
  },
  f_string_raw: {
    title: 'inside the braces of an rf-string',
    source: (c) => py(`s = rf"{${c.text}}"`),
    line: 1,
  },
  f_string_argument: {
    title: 'inside the braces of an f-string, with an argument that holds quotes and a hash',
    source: (c) => py(`s = f"{${c.withStringArgument}}"`),
    line: 1,
  },
  // Python 3.12 lets an f-string reuse its own quotes inside the braces.
  code_after_f_string_nested_quotes: {
    title: 'as code after an f-string whose braces hold a string in the same quotes',
    source: (c) => py(`s = f"{"#"}"; ${c.text}`),
    line: 1,
  },
};

/** Files whose findings do not follow the one-call, one-finding shape above. */
const OTHER_CASES: Record<string, { title: string; source: string; expected: Row[] }> = {
  // ---- The text of the string is itself run ----
  'run_pickle_by_exec.py': {
    title: 'pickle.load in a string passed to exec()',
    source: py('exec("pickle.load(fh)")'),
    expected: [[1, 'critical', PICKLE], [1, 'medium', EXEC]],
  },
  'run_pickle_by_eval.py': {
    title: 'pickle.load in a string passed to eval()',
    source: py("obj = eval('pickle.load(fh)')"),
    expected: [[1, 'critical', PICKLE], [1, 'medium', EXEC]],
  },
  'run_yaml_by_exec.py': {
    title: 'yaml.load( in a string passed to exec()',
    source: py('exec("yaml.load(fh)")'),
    expected: [[1, 'high', YAML], [1, 'medium', EXEC]],
  },
  'run_pickle_by_name.py': {
    title: 'pickle.load in a string that exec() runs by name',
    source: py('code = "pickle.load(fh)"', 'exec(code)'),
    expected: [[1, 'critical', PICKLE], [2, 'medium', EXEC]],
  },
  'run_yaml_by_name.py': {
    title: 'yaml.load( in a string that eval() runs by name',
    source: py("code = 'yaml.load(fh)'", 'obj = eval(code)'),
    expected: [[1, 'high', YAML], [2, 'medium', EXEC]],
  },

  // ---- exec() of decoded data, where a comment or a string shares the line ----
  'decoded_in_comment.py': {
    title: 'exec( on decoded data in a comment line',
    source: py('import base64', '# exec(base64.b64decode(S))'),
    expected: [[2, 'critical', EXEC]],
  },
  'decoded_in_string.py': {
    title: 'exec( on decoded data in a single-quoted string',
    source: py('import base64', "s = 'exec(base64.b64decode(S))'"),
    expected: [[2, 'critical', EXEC]],
  },
  'decoded_then_comment.py': {
    title: 'exec( on decoded data before a comment',
    source: py('import base64', "exec(base64.b64decode(S))  # don't"),
    expected: [[2, 'critical', EXEC]],
  },
  'decoded_after_hash_string.py': {
    title: 'exec( on decoded data after a string that holds a hash',
    source: py('import base64', "s = '#'; exec(base64.b64decode(S))"),
    expected: [[2, 'critical', EXEC]],
  },
  'decoded_after_apostrophe_string.py': {
    title: 'exec( on decoded data after a string that holds an apostrophe',
    source: py('import base64', `s = "it's"; exec(base64.b64decode(S))`),
    expected: [[2, 'critical', EXEC]],
  },
  'decoded_hash_argument.py': {
    title: 'exec( on decoded data whose argument holds a string with a hash',
    source: py('import base64', "exec(base64.b64decode(S + '#'))"),
    expected: [[2, 'critical', EXEC]],
  },
  'decoded_hash_before_call.py': {
    title: 'exec( on a string with a hash joined to decoded data',
    source: py('import base64', "exec('#' + base64.b64decode(S).decode())"),
    expected: [[2, 'critical', EXEC]],
  },
  'named_then_comment.py': {
    title: 'exec( on a name assigned from decoded data on a line that ends in a comment',
    source: py('import base64', "code = base64.b64decode(S)  # don't", "exec(code)  # don't"),
    expected: [[3, 'critical', EXEC]],
  },
  'named_hash_argument.py': {
    title: 'exec( on a name assigned from decoded data whose argument holds a hash',
    source: py('import base64', "code = base64.b64decode(S + '#')", "exec('#' + code.decode())"),
    expected: [[3, 'critical', EXEC]],
  },
  'named_after_hash_string.py': {
    title: 'exec( on a name assigned from decoded data, after a string that holds a hash',
    source: py('import base64', 'code = base64.b64decode(S)', "s = '#'; exec(code)"),
    expected: [[3, 'critical', EXEC]],
  },
  'named_from_string.py': {
    title: 'exec( on a name assigned a string that names a decoder',
    source: py('import base64', "code = 'base64.b64decode(S)'", 'exec(code)'),
    expected: [[3, 'critical', EXEC]],
  },
  'named_in_f_string.py': {
    title: 'exec( on a name assigned from decoded data, inside the braces of an f-string',
    source: py('import base64', 'code = base64.b64decode(S)', 's = f"{exec(code)}"'),
    expected: [[3, 'critical', EXEC]],
  },
};

const failedRows = (findings: SecurityFinding[], file: string): Row[] =>
  findings
    .filter((f) => f.checkId === 'NEMO-009' && f.file === file && !f.passed)
    .map((f) => [f.line as number, f.severity, f.name]);

describe('NEMO-009 (Python): calls on lines that hold a comment or a string', () => {
  describe.each(Object.entries(CALLS).map(([key, call]) => ({ key, call })))('$call.text', ({ call }) => {
    let findings: SecurityFinding[];

    beforeAll(async () => {
      const dir = tempDir('hma-nemo009-py-context-');
      for (const [name, context] of Object.entries(CONTEXTS)) {
        await fs.writeFile(path.join(dir, `${name}.py`), context.source(call));
      }
      findings = (await new HardeningScanner().scan({ targetDir: dir })).findings;
    });

    it.each(Object.entries(CONTEXTS).map(([name, c]) => ({ file: `${name}.py`, ...c })))(
      'is reported $title ($file)',
      ({ file, line }) => {
        expect(failedRows(findings, file)).toEqual([[line, call.severity, call.name]]);
      },
    );
  });

  describe('strings that are run, and exec() of decoded data', () => {
    let findings: SecurityFinding[];

    beforeAll(async () => {
      const dir = tempDir('hma-nemo009-py-context-');
      for (const [name, { source }] of Object.entries(OTHER_CASES)) {
        await fs.writeFile(path.join(dir, name), source);
      }
      findings = (await new HardeningScanner().scan({ targetDir: dir })).findings;
    });

    it.each(Object.entries(OTHER_CASES).map(([file, c]) => ({ file, ...c })))(
      'reports $title ($file)',
      ({ file, expected }) => {
        expect(failedRows(findings, file)).toEqual(expected);
      },
    );
  });
});
