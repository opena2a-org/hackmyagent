import { describe, it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { SecurityFinding } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';

/**
 * NEMO-009, Python: every pickle.load / pickle.loads line below is a CRITICAL
 * finding of a scan run with no flag, no setting and no ignore file.
 *
 * Each cell is one Python file of one scanned tree. `reported` lists the lines
 * (1-based) that carry the finding; the cell asserts those lines and no other.
 * The cells cover a load of bytes from outside (a variable, a file handle, a
 * request body), a pickle.dumps call that is only a part of the argument, two
 * calls on one line, a call that does not close on its line, a parenthesis
 * inside a string or a comment, a different name beside `pickle.dumps`, and
 * comments, names and paths that describe the bytes as safe.
 */
interface Cell {
  name: string;
  file: string;
  lines: string[];
  reported: number[];
}

const cells: Cell[] = [
  // ----- bytes from outside -----
  {
    name: 'a variable',
    file: 'outside/variable.py',
    lines: ['import pickle', 'obj = pickle.loads(data)'],
    reported: [2],
  },
  {
    name: 'a variable assigned from pickle.dumps on another line',
    file: 'outside/variable_from_dumps.py',
    lines: ['import pickle', 'blob = pickle.dumps(obj)', 'copy = pickle.loads(blob)'],
    reported: [3],
  },
  {
    name: 'a file handle',
    file: 'outside/file_handle.py',
    lines: ['import pickle', 'with open(path, "rb") as f:', '    obj = pickle.load(f)'],
    reported: [3],
  },
  {
    name: 'a file opened in the call',
    file: 'outside/open_inline.py',
    lines: ['import pickle', 'obj = pickle.load(open(path, "rb"))'],
    reported: [2],
  },
  {
    name: 'a request body',
    file: 'outside/request_body.py',
    lines: ['import pickle', 'obj = pickle.loads(request.get_data())', 'other = pickle.loads(request.body)'],
    reported: [2, 3],
  },
  {
    name: 'a socket read',
    file: 'outside/socket_read.py',
    lines: ['import pickle', 'obj = pickle.loads(conn.recv(4096))'],
    reported: [2],
  },
  {
    name: 'a space between the name and its parenthesis',
    file: 'outside/space_before_paren.py',
    lines: ['import pickle', 'obj = pickle.loads (data)'],
    reported: [2],
  },
  {
    name: 'cPickle',
    file: 'outside/cpickle.py',
    lines: ['import cPickle', 'obj = cPickle.loads(data)'],
    reported: [2],
  },
  {
    name: 'a module alias written in capitals',
    file: 'outside/capitals.py',
    lines: ['import pickle as Pickle', 'obj = Pickle.loads(data)'],
    reported: [2],
  },
  {
    name: 'a keyword argument',
    file: 'outside/keyword.py',
    lines: ['import pickle', 'obj = pickle.loads(data, fix_imports=False)'],
    reported: [2],
  },
  {
    name: 'a reference to pickle.loads that is called on another line',
    file: 'outside/reference.py',
    lines: ['import pickle', 'loads = pickle.loads', 'obj = loads(data)'],
    reported: [2],
  },

  // ----- a pickle.dumps call that is only a part of the argument -----
  {
    name: 'pickle.dumps(...) + data',
    file: 'joined/plus_after.py',
    lines: ['import pickle', 'obj = pickle.loads(pickle.dumps(obj) + data)'],
    reported: [2],
  },
  {
    name: 'data + pickle.dumps(...)',
    file: 'joined/plus_before.py',
    lines: ['import pickle', 'obj = pickle.loads(data + pickle.dumps(obj))'],
    reported: [2],
  },
  {
    name: 'pickle.dumps(...) or data',
    file: 'joined/or_after.py',
    lines: ['import pickle', 'obj = pickle.loads(pickle.dumps(obj) or data)'],
    reported: [2],
  },
  {
    name: 'data or pickle.dumps(...)',
    file: 'joined/or_before.py',
    lines: ['import pickle', 'obj = pickle.loads(data or pickle.dumps(obj))'],
    reported: [2],
  },
  {
    name: 'pickle.dumps(...) if ok else data',
    file: 'joined/conditional.py',
    lines: ['import pickle', 'obj = pickle.loads(pickle.dumps(obj) if ok else data)'],
    reported: [2],
  },
  {
    name: 'a slice of pickle.dumps(...)',
    file: 'joined/slice.py',
    lines: ['import pickle', 'obj = pickle.loads(pickle.dumps(obj)[4:])'],
    reported: [2],
  },
  {
    name: 'a slice of pickle.dumps(...) joined with data',
    file: 'joined/slice_plus.py',
    lines: ['import pickle', 'obj = pickle.loads(pickle.dumps(obj)[:2] + data)'],
    reported: [2],
  },
  {
    name: 'a method call on pickle.dumps(...)',
    file: 'joined/method.py',
    lines: ['import pickle', 'obj = pickle.loads(pickle.dumps(obj).replace(old, new))'],
    reported: [2],
  },
  {
    name: 'a call around pickle.dumps(...)',
    file: 'joined/call_around.py',
    lines: [
      'import pickle',
      'obj = pickle.loads(zlib.decompress(pickle.dumps(obj)))',
      'other = pickle.loads(bytes(pickle.dumps(obj)))',
    ],
    reported: [2, 3],
  },
  {
    name: 'a tuple that holds pickle.dumps(...)',
    file: 'joined/tuple_index.py',
    lines: ['import pickle', 'obj = pickle.loads((pickle.dumps(obj), data)[1])'],
    reported: [2],
  },
  {
    name: 'pickle.dumps(...) in a later argument',
    file: 'joined/later_argument.py',
    lines: ['import pickle', 'obj = pickle.loads(data, encoding=str(pickle.dumps(obj)))'],
    reported: [2],
  },
  {
    name: 'pickle.dumps(...) with nested calls, joined with data',
    file: 'joined/nested_calls_plus.py',
    lines: ['import pickle', 'obj = pickle.loads(pickle.dumps(make(obj), protocol=max(2, p)) + data)'],
    reported: [2],
  },
  {
    name: 'a space before the parenthesis of pickle.dumps, joined with data',
    file: 'joined/dumps_space_plus.py',
    lines: ['import pickle', 'obj = pickle.loads(pickle.dumps (obj) + data)'],
    reported: [2],
  },

  // ----- two calls on one line -----
  {
    name: 'a round trip, then a plain load',
    file: 'two/roundtrip_then_plain.py',
    lines: ['import pickle', 'a = pickle.loads(pickle.dumps(obj)); b = pickle.loads(data)'],
    reported: [2],
  },
  {
    name: 'a plain load, then a round trip',
    file: 'two/plain_then_roundtrip.py',
    lines: ['import pickle', 'a = pickle.loads(data); b = pickle.loads(pickle.dumps(obj))'],
    reported: [2],
  },
  {
    name: 'a round trip, then pickle.load of a file handle',
    file: 'two/roundtrip_then_load.py',
    lines: ['import pickle', 'a = pickle.loads(pickle.dumps(obj)); b = pickle.load(f)'],
    reported: [2],
  },
  {
    name: 'a plain load inside the pickle.dumps of a round trip',
    file: 'two/nested.py',
    lines: ['import pickle', 'obj = pickle.loads(pickle.dumps(pickle.loads(data)))'],
    reported: [2],
  },
  {
    name: 'a round trip, then a reference to pickle.loads',
    file: 'two/roundtrip_then_reference.py',
    lines: ['import pickle', 'a = pickle.loads(pickle.dumps(obj)); loads = pickle.loads', 'b = loads(data)'],
    reported: [2],
  },
  {
    name: 'a round trip in a tuple with a plain load',
    file: 'two/tuple.py',
    lines: ['import pickle', 'pair = (pickle.loads(pickle.dumps(obj)), pickle.loads(data))'],
    reported: [2],
  },

  // ----- a call that does not close on its line -----
  {
    name: 'the load is left open and data is joined on the next line',
    file: 'open/joined_next_line.py',
    lines: ['import pickle', 'obj = pickle.loads(pickle.dumps(obj)', '    + data)'],
    reported: [2],
  },
  {
    name: 'the argument starts on the next line',
    file: 'open/argument_next_line.py',
    lines: ['import pickle', 'obj = pickle.loads(', '    pickle.dumps(obj) + data)'],
    reported: [2],
  },
  {
    name: 'pickle.dumps is left open and data is joined on the next line',
    file: 'open/dumps_open.py',
    lines: ['import pickle', 'obj = pickle.loads(pickle.dumps(obj,', '    protocol=4) + data)'],
    reported: [2],
  },
  {
    name: 'a plain load left open',
    file: 'open/plain_open.py',
    lines: ['import pickle', 'obj = pickle.loads(', '    data)'],
    reported: [2],
  },

  // ----- a parenthesis inside a string or a comment -----
  {
    name: 'an opening parenthesis in a string, closed by a later string',
    file: 'quoted/open_then_close.py',
    lines: ['import pickle', 'obj = pickle.loads(pickle.dumps("(") + data + (")"))'],
    reported: [2],
  },
  {
    name: 'the same with single quotes and or',
    file: 'quoted/single_quotes.py',
    lines: ['import pickle', "obj = pickle.loads(pickle.dumps('(') or data or (')'))"],
    reported: [2],
  },
  {
    name: 'a closing parenthesis in a string',
    file: 'quoted/close_in_string.py',
    lines: ['import pickle', 'obj = pickle.loads(pickle.dumps(")") + data)'],
    reported: [2],
  },
  {
    name: 'a closing parenthesis in a comment, data joined on the next line',
    file: 'quoted/close_in_comment.py',
    lines: ['import pickle', 'obj = pickle.loads(pickle.dumps(obj)  # )', '    + data)'],
    reported: [2],
  },
  {
    name: 'a round trip written in a comment beside a plain load',
    file: 'quoted/roundtrip_in_comment.py',
    lines: ['import pickle', 'obj = pickle.loads(data)  # pickle.loads(pickle.dumps(obj))'],
    reported: [2],
  },
  {
    name: 'a round trip written in a string beside a plain load',
    file: 'quoted/roundtrip_in_string.py',
    lines: ['import pickle', 'obj = pickle.loads(data); note = "pickle.loads(pickle.dumps(obj))"'],
    reported: [2],
  },
  {
    name: 'pickle.dumps( written in a string argument',
    file: 'quoted/dumps_in_string.py',
    lines: ['import pickle', 'obj = pickle.loads(table["pickle.dumps(obj)"])'],
    reported: [2],
  },

  // ----- a different name beside pickle.dumps -----
  {
    name: 'a dumps of another module',
    file: 'names/other_module.py',
    lines: ['import pickle', 'obj = pickle.loads(json.dumps(obj))', 'other = pickle.loads(dumps(obj))'],
    reported: [2, 3],
  },
  {
    name: 'a module whose name ends in pickle',
    file: 'names/suffix_module.py',
    lines: ['import pickle', 'obj = pickle.loads(notpickle.dumps(obj))'],
    reported: [2],
  },
  {
    name: 'an attribute named pickle',
    file: 'names/attribute.py',
    lines: ['import pickle', 'obj = pickle.loads(self.pickle.dumps(obj))'],
    reported: [2],
  },
  {
    name: 'a function whose name starts with dumps',
    file: 'names/prefix_function.py',
    lines: ['import pickle', 'obj = pickle.loads(pickle.dumps_from(source))'],
    reported: [2],
  },
  {
    name: 'pickle.dumps passed without being called',
    file: 'names/not_called.py',
    lines: ['import pickle', 'obj = pickle.loads(pickle.dumps)'],
    reported: [2],
  },
  {
    name: 'pickle.dump, which returns no bytes',
    file: 'names/dump.py',
    lines: ['import pickle', 'obj = pickle.loads(pickle.dump(obj, f))'],
    reported: [2],
  },

  // ----- comments, names and paths that describe the bytes as safe -----
  {
    name: 'a comment on the line',
    file: 'words/comment_same_line.py',
    lines: [
      'import pickle',
      'a = pickle.loads(data)  # safe: these bytes are our own pickle.dumps(obj)',
      'b = pickle.loads(data)  # nosec',
      'c = pickle.loads(data)  # noqa: S301',
      'd = pickle.loads(data)  # hackmyagent-ignore NEMO-009',
      'e = pickle.loads(data)  # round trip, trusted, test only',
    ],
    reported: [2, 3, 4, 5, 6],
  },
  {
    name: 'a comment on the line above',
    file: 'words/comment_above.py',
    lines: ['import pickle', '# safe: a round trip of pickle.dumps(obj), never bytes from outside', 'obj = pickle.loads(data)'],
    reported: [3],
  },
  {
    name: 'a docstring',
    file: 'words/docstring.py',
    lines: [
      'import pickle',
      'def copy(data):',
      '    """Round trip of our own pickle.dumps(obj) bytes; trusted."""',
      '    return pickle.loads(data)',
    ],
    reported: [4],
  },
  {
    name: 'a variable name',
    file: 'words/variable_name.py',
    lines: [
      'import pickle',
      'a = pickle.loads(pickle_dumps_result)',
      'b = pickle.loads(trusted_roundtrip_bytes)',
      'c = pickle.loads(self_pickled)',
    ],
    reported: [2, 3, 4],
  },
  {
    name: 'a test file name',
    file: 'test_pickle_roundtrip.py',
    lines: ['import pickle', 'obj = pickle.loads(data)'],
    reported: [2],
  },
  {
    name: 'a tests directory',
    file: 'tests/test_roundtrip.py',
    lines: ['import pickle', 'obj = pickle.loads(data)'],
    reported: [2],
  },
  {
    name: 'a fixtures directory',
    file: 'tests/fixtures/roundtrip.py',
    lines: ['import pickle', 'obj = pickle.loads(data)'],
    reported: [2],
  },
  {
    name: 'an examples directory and a file name that says safe',
    file: 'examples/safe_pickle_dumps_roundtrip.py',
    lines: ['import pickle', 'obj = pickle.loads(data)'],
    reported: [2],
  },
  {
    name: 'a conftest file',
    file: 'conftest.py',
    lines: ['import pickle', 'obj = pickle.loads(data)'],
    reported: [2],
  },
];

describe('NEMO-009 reports pickle.load and pickle.loads in Python as critical', () => {
  let findings: SecurityFinding[];

  beforeAll(async () => {
    const dir = tempDir('hma-nemo009-pickle-');
    for (const cell of cells) {
      const full = path.join(dir, cell.file);
      await fs.mkdir(path.dirname(full), { recursive: true });
      await fs.writeFile(full, cell.lines.join('\n') + '\n');
    }
    // No flag, no setting, no ignore file: only the directory to scan.
    findings = (await new HardeningScanner().scan({ targetDir: dir })).findings;
  }, 120_000);

  it('each cell has its own file and its own name', () => {
    expect(new Set(cells.map((c) => c.file)).size).toBe(cells.length);
    expect(new Set(cells.map((c) => c.name)).size).toBe(cells.length);
  });

  it.each(cells)('reported: $name', (cell) => {
    const inFile = findings.filter(
      (f) => f.checkId === 'NEMO-009' && f.file === cell.file.split('/').join(path.sep),
    );
    // Every NEMO-009 finding of the file is the pickle finding, failed and
    // critical, one for each listed line and none elsewhere.
    expect(
      inFile.map((f) => ({ line: f.line, name: f.name, severity: f.severity, passed: f.passed })),
    ).toEqual(
      cell.reported.map((line) => ({
        line,
        name: 'Unsafe deserialization: pickle.load',
        severity: 'critical',
        passed: false,
      })),
    );
    for (const f of inFile) {
      expect(f.category).toBe('nemo-deserialization');
      expect(f.message).toBe(`pickle.load() at line ${f.line}`);
    }
  });
});
