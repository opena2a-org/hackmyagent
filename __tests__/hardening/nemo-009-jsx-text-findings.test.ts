import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';

/**
 * NEMO-009 on TypeScript and JavaScript files that hold JSX, as it reports
 * them today.
 *
 * The report behind this file: `secure --ci` on a Next.js site gave two
 * critical findings, "Unsafe deserialization: eval()" and "Unsafe
 * deserialization: new Function()", on the line of a blog page that reads
 * `<span>eval() and new Function()</span>`.
 *
 * Each test writes a small tree, scans it with no flag, no setting and no
 * ignore file, and compares every failed NEMO-009 finding of the scan with
 * the rows it expects: file, name, line and severity.
 *
 * The blocks vary one thing each:
 *   1. nothing: a page of the shape the report cites, with the text on the
 *      line the report cites;
 *   2. the JSX text that holds the names;
 *   3. the name and the folder of the file that holds the text;
 *   4. where a call stands in a file that holds JSX: in an expression, in an
 *      attribute, beside an element, between two elements;
 *   5. what else on the page is written with `<` and `>`: type arguments,
 *      type assertions, comparisons, and tags inside strings, comments and
 *      regular expressions.
 */

const EVAL = 'Unsafe deserialization: eval()';
const INDIRECT = 'Unsafe deserialization: indirect eval()';
const NEW_FUNCTION = 'Unsafe deserialization: new Function()';
const JSON5 = 'Unsafe deserialization: JSON5.parse';

/** One failed NEMO-009 finding: [file, name, line, severity]. */
type Row = [string, string, number, string];

/**
 * Write `files` (path relative to the scanned root, mapped to its text) into
 * a new directory, scan that directory, and return every failed NEMO-009
 * finding, ordered by file and then by line.
 */
async function reported(files: Record<string, string>): Promise<Row[]> {
  const root = tempDir('hma-nemo009-jsx-text-');
  for (const [relative, text] of Object.entries(files)) {
    const target = path.join(root, relative);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, text);
  }
  const result = await new HardeningScanner().scan({ targetDir: root });
  return result.findings
    .filter((f) => f.checkId === 'NEMO-009' && !f.passed)
    .map((f): Row => [String(f.file).split(path.sep).join('/'), f.name, Number(f.line), f.severity])
    .sort((a, b) => (a[0] === b[0] ? a[2] - b[2] : a[0] < b[0] ? -1 : 1));
}

const text = (...lines: string[]): string => lines.join('\n') + '\n';

/** The rows of one file: [name, line, severity] each. */
const rowsOf = (file: string, rows: Array<[string, number, string]>): Row[] =>
  rows.map(([name, line, severity]): Row => [file, name, line, severity]);

/** The line the report quotes. */
const SPAN = '<span>eval() and new Function()</span>';

describe('NEMO-009 and JSX: a page of the shape the report cites', () => {
  const PAGE = 'app/blogs/state-of-ai-agent-security/page.tsx';
  const LINE = 287;

  // A page component: a heading, numbered paragraphs, and a list whose one
  // item holds the quoted text on line 287.
  const head = [
    "import type { Metadata } from 'next';",
    '',
    "export const metadata: Metadata = { title: 'State of AI Agent Security' };",
    '',
    'export default function Page() {',
    '  return (',
    '    <article>',
    '      <h1>State of AI Agent Security</h1>',
  ];
  const paragraphs: string[] = [];
  for (let n = 1; head.length + paragraphs.length < LINE - 3; n++) {
    paragraphs.push(`      <p>Paragraph ${n} of the report.</p>`);
  }
  const lines = [
    ...head,
    ...paragraphs,
    '      <ul>',
    '        <li>',
    `          ${SPAN}`,
    '        </li>',
    '      </ul>',
    '    </article>',
    '  );',
    '}',
  ];
  const source = text(...lines);

  it('the page holds the quoted text on line 287 and names eval and Function nowhere else', () => {
    expect(lines[LINE - 1].trim()).toBe(SPAN);
    expect(lines.flatMap((line, index) => (/eval|Function\(/.test(line) ? [index + 1] : []))).toEqual([LINE]);
  });

  it('eval() and new Function() are critical findings at line 287', async () => {
    expect(await reported({ [PAGE]: source })).toEqual([
      [PAGE, EVAL, LINE, 'critical'],
      [PAGE, NEW_FUNCTION, LINE, 'critical'],
    ]);
  });

  it('the same two findings with a package.json and a layout beside the page', async () => {
    const rows = await reported({
      [PAGE]: source,
      'app/layout.tsx': text(
        'export default function RootLayout({ children }: { children: React.ReactNode }) {',
        '  return (',
        '    <html lang="en">',
        '      <body>{children}</body>',
        '    </html>',
        '  );',
        '}',
      ),
      'package.json': JSON.stringify({ name: 'site', private: true, scripts: { build: 'next build' } }, null, 2) + '\n',
    });
    expect(rows).toEqual([
      [PAGE, EVAL, LINE, 'critical'],
      [PAGE, NEW_FUNCTION, LINE, 'critical'],
    ]);
  });

  it('the quoted line as the only line of a page: both critical at line 1', async () => {
    expect(await reported({ 'page.tsx': text(SPAN) })).toEqual([
      ['page.tsx', EVAL, 1, 'critical'],
      ['page.tsx', NEW_FUNCTION, 1, 'critical'],
    ]);
  });
});

describe('NEMO-009 and JSX: the text that holds the names', () => {
  const BOTH_1: Array<[string, number, string]> = [
    [EVAL, 1, 'critical'],
    [NEW_FUNCTION, 1, 'critical'],
  ];

  // [the text, the lines of page.tsx, the findings]
  const cases: Array<[string, string[], Array<[string, number, string]>]> = [
    ['an element opened and closed on one line', [`const note = ${SPAN};`], BOTH_1],
    [
      'the text on a line of its own between the tags',
      ['const note = (', '  <p>', '    eval() and new Function()', '  </p>', ');'],
      [
        [EVAL, 3, 'critical'],
        [NEW_FUNCTION, 3, 'critical'],
      ],
    ],
    ['one name with an argument, in <code>', ['const note = <code>eval(userInput)</code>;'], [[EVAL, 1, 'critical']]],
    ['each name in its own <code> inside a sentence', ['const note = <p>Avoid <code>eval()</code> and <code>new Function()</code>.</p>;'], BOTH_1],
    ['a fragment', ['const note = <>eval() and new Function()</>;'], BOTH_1],
    ['a component with an attribute', ['const note = <Note title="Risky calls">eval() and new Function()</Note>;'], BOTH_1],
    ['a component named with a dot', ['const note = <UI.Note>eval() and new Function()</UI.Note>;'], BOTH_1],
    ['text after a <br />', ['const note = <p>Two calls:<br />eval() and new Function()</p>;'], BOTH_1],
    ['text after an expression', ['const note = <p>{count} uses of eval() and new Function()</p>;'], BOTH_1],
    ['text before an expression', ['const note = <p>eval() and new Function() appear {count} times</p>;'], BOTH_1],
    ['text after an attribute that holds an arrow function', ['const note = <a onClick={() => open()}>eval() and new Function()</a>;'], BOTH_1],
    ['text with character entities', ['const note = <p>&ldquo;eval()&rdquo; &amp; new Function()</p>;'], BOTH_1],
    ['text with a slash', ['const note = <p>and/or eval() / new Function()</p>;'], BOTH_1],
    ['text with an apostrophe before the name', ["const note = <p>Don't call eval() here</p>;"], [[EVAL, 1, 'critical']]],
    ['text with &gt; before the name', ['const note = <p>a &gt; b, then eval() runs</p>;'], [[EVAL, 1, 'critical']]],
    ['text between two quoted braces', ["const note = <p>{'{'} eval() {'}'}</p>;"], [[EVAL, 1, 'critical']]],
    [
      'globalThis.eval and window.eval',
      ['const note = <span>globalThis.eval(x) and window.eval(x)</span>;'],
      [[INDIRECT, 1, 'critical']],
    ],
    [
      'all four names of the rule',
      ['const note = <span>eval(x), (0, eval)(x), new Function(x) and JSON5.parse(x)</span>;'],
      [
        [EVAL, 1, 'critical'],
        [INDIRECT, 1, 'critical'],
        [NEW_FUNCTION, 1, 'critical'],
        [JSON5, 1, 'high'],
      ],
    ],
    [
      'two statements shown inside <pre>',
      ['const sample = (', '  <pre>', '    const run = new Function(body);', '    eval(payload);', '  </pre>', ');'],
      [
        [NEW_FUNCTION, 3, 'critical'],
        [EVAL, 4, 'critical'],
      ],
    ],
    ['a call as the text of <script>', ['const tag = <script>eval(location.hash.slice(1))</script>;'], [[EVAL, 1, 'critical']]],
  ];

  for (const [what, lines, rows] of cases) {
    it(`${what}: ${rows.map(([name, line, severity]) => `${name.replace('Unsafe deserialization: ', '')} ${severity} at line ${line}`).join(', ')}`, async () => {
      expect(await reported({ 'page.tsx': text(...lines) })).toEqual(rowsOf('page.tsx', rows));
    });
  }
});

describe('NEMO-009 and JSX: the name and the folder of the file', () => {
  const source = text('export default function Page() {', `  return ${SPAN};`, '}');

  const paths = [
    'page.tsx',
    'page.jsx',
    'page.js',
    'page.mjs',
    'page.cjs',
    'page.ts',
    'app/page.tsx',
    'app/blog/[slug]/page.tsx',
    'pages/index.jsx',
    'src/components/Note.tsx',
    'components/Note.stories.tsx',
    'components/Note.test.tsx',
    '__tests__/Note.test.tsx',
    'content/posts/security.tsx',
    'docs/page.tsx',
    'examples/page.jsx',
    'website/src/pages/index.js',
  ];

  for (const file of paths) {
    it(`${file}: eval() and new Function() are critical findings at line 2`, async () => {
      expect(await reported({ [file]: source })).toEqual([
        [file, EVAL, 2, 'critical'],
        [file, NEW_FUNCTION, 2, 'critical'],
      ]);
    });
  }
});

describe('NEMO-009 and JSX: a call in a file that holds JSX', () => {
  // [where the call stands, the lines of page.tsx, the name, the line of the call]
  const cases: Array<[string, string[], string, number]> = [
    ['in an expression that is the whole content of an element', ['const out = <span>{eval(code)}</span>;'], EVAL, 1],
    ['in an expression with text on both sides', ['const out = <span>result: {eval(code)} done</span>;'], EVAL, 1],
    ['in a template literal inside an expression', ['const out = <span>{`${eval(code)}`}</span>;'], EVAL, 1],
    [
      'in an expression on a line of its own between two lines of text',
      ['const out = (', '  <p>', '    The result is', '    {eval(code)}', '    as computed.', '  </p>', ');'],
      EVAL,
      4,
    ],
    [
      'in the body of a callback inside an expression',
      ['const list = (', '  <ul>', '    {items.map((item) => {', '      const value = eval(item);', '      return <li key={item}>{value}</li>;', '    })}', '  </ul>', ');'],
      EVAL,
      4,
    ],
    ['in an expression of an element nested in a callback', ['const list = <ul>{items.map((i) => <li key={i}>{eval(i)}</li>)}</ul>;'], EVAL, 1],
    ['in an arrow function given to an attribute', ['const run = <button onClick={() => eval(code)}>Run</button>;'], EVAL, 1],
    ['new Function( given to an attribute', ['const run = <button onClick={new Function(code)}>Run</button>;'], NEW_FUNCTION, 1],
    [
      'in an attribute on a line of its own',
      ['const run = (', '  <button', '    onClick={() => eval(code)}', '  >', '    Run', '  </button>', ');'],
      EVAL,
      3,
    ],
    [
      'in an attribute of an element whose text names eval()',
      ['const run = <a onClick={() => eval(code)}>eval() docs</a>;'],
      EVAL,
      1,
    ],
    ['after an element whose text names eval(), on the same line', ['const note = <span>eval() docs</span>; eval(code);'], EVAL, 1],
    ['after a self-closing element, on the same line', ['const br = <br />; eval(code);'], EVAL, 1],
    ['after a closed element, on the same line', ['const ok = <span>ok</span>; eval(code);'], EVAL, 1],
    ['before an element, on the same line', ['eval(code); const ok = <span>ok</span>;'], EVAL, 1],
    ['as the other branch of a conditional', ['const out = ready ? <span>ok</span> : eval(code);'], EVAL, 1],
    ['after && beside an element', ['const out = <span>ok</span> && eval(code);'], EVAL, 1],
    ['on the line after a closed element', ['const ok = <span>ok</span>;', 'eval(code);'], EVAL, 2],
    ['on a line between two closed elements', ['const one = <span>ok</span>;', 'eval(code);', 'const two = <span>ok</span>;'], EVAL, 2],
    [
      'on a line between two elements, the first written without a semicolon',
      ['const one = <span>ok</span>', 'eval(code);', 'const two = <span>ok</span>;'],
      EVAL,
      2,
    ],
    ['on the line after an opening tag that has no closing tag', ['const open = <div>', 'eval(payload);'], EVAL, 2],
    ['after an expression that holds a closing tag in a string', ["const out = <span>{'</span>'}{eval(code)}</span>;"], EVAL, 1],
    ['after a JSX comment that holds a closing tag', ['const out = <span>{/* </span> */}{eval(code)}</span>;'], EVAL, 1],
    ['after a comparison written with <', ['if (a < b) eval(code);', 'const more = d > e;'], EVAL, 1],
    ['in an arrow function with a type parameter', ['const run = <T,>(x: T) => eval(String(x));'], EVAL, 1],
    [
      'in an arrow function with a type parameter, above an element of the same name',
      ['const run = <T extends string>(x: T) => eval(x);', 'const tag = <T>ok</T>;'],
      EVAL,
      1,
    ],
  ];

  for (const [where, lines, name, line] of cases) {
    it(`${where}: one critical finding at line ${line}`, async () => {
      expect(await reported({ 'page.tsx': text(...lines) })).toEqual([['page.tsx', name, line, 'critical']]);
    });
  }
});

describe('NEMO-009 and JSX: a call beside other text written with < and >', () => {
  // [what is written with < and >, the lines of the file, the name, the line of the call]
  const cases: Array<[string, string[], string, number]> = [
    ['a type assertion before eval(', ['const value = <string>eval(payload);'], EVAL, 1],
    ['a type assertion before eval( and a comment that holds its closing tag', ['const value = <any>eval(payload); // </any>'], EVAL, 1],
    ['a type assertion before new Function(', ['const build = <Function>new Function(body);'], NEW_FUNCTION, 1],
    ['a type parameter of an arrow function', ['const run = <T>(x: T) => eval(String(x));'], EVAL, 1],
    ['a type argument of the call that takes the result', ['const value = identity<string>(eval(payload));'], EVAL, 1],
    ['a return type on the line above', ['async function run(payload: string): Promise<void> {', '  eval(payload);', '}'], EVAL, 2],
    ['type arguments of a constructor earlier on the line', ['const seen = new Map<string, number>(); eval(payload);'], EVAL, 1],
    ['two comparisons on the line', ['if (a < b && c > d) eval(payload);'], EVAL, 1],
    ['a comparison on the line above and one on the line below', ['const low = a <span;', 'eval(payload);', 'const high = b </span>/2;'], EVAL, 2],
    ['strings that hold tags, on the same line', ["const open = '<span>'; eval(payload); const close = '</span>';"], EVAL, 1],
    ['strings that hold tags, on the lines above and below', ["const open = '<span>';", 'eval(payload);', "const close = '</span>';"], EVAL, 2],
    ['a string that holds an opening tag, on the line above', ["const open = '<div>';", 'eval(payload);'], EVAL, 2],
    ['template literals that hold tags, on the same line', ['const open = `<span>`; eval(payload); const close = `</span>`;'], EVAL, 1],
    ['line comments that hold tags, above and below', ['// <span>', 'eval(payload);', '// </span>'], EVAL, 2],
    ['a line comment that holds an opening tag, above', ['// <div>', 'eval(payload);'], EVAL, 2],
    ['block comments that hold tags, on the same line', ['/* <span> */ eval(payload); /* </span> */'], EVAL, 1],
    [
      'a block comment that holds an element, above',
      ['/**', ' * Renders <span>the result</span> of the expression.', ' */', 'const value = eval(payload);'],
      EVAL,
      4,
    ],
    ['regular expressions that hold tags, on the same line', ['const open = /<span>/; eval(payload); const close = /<\\/span>/;'], EVAL, 1],
  ];

  for (const [what, lines, name, line] of cases) {
    it(`${what}: one critical finding at line ${line}`, async () => {
      expect(await reported({ 'agent.ts': text(...lines) })).toEqual([['agent.ts', name, line, 'critical']]);
    });
  }

  // `a <b> eval(c) </b>/g` compares a with b, the result with eval(c), and
  // that result with the regular expression /b>/g: eval( is called.
  const chain = text('const result = a <b> eval(c) </b>/g;');
  for (const file of ['agent.ts', 'agent.js', 'agent.mjs', 'agent.cjs', 'agent.tsx', 'agent.jsx']) {
    it(`a chain of comparisons that ends in a regular expression, in ${file}: one critical finding at line 1`, async () => {
      expect(await reported({ [file]: chain })).toEqual([[file, EVAL, 1, 'critical']]);
    });
  }

  // A type assertion is TypeScript syntax; the same line is given to every
  // extension the rule reads.
  const assertion = text('const value = <string>eval(payload);');
  for (const file of ['agent.js', 'agent.mjs', 'agent.cjs', 'agent.tsx', 'agent.jsx']) {
    it(`<string> before eval(, in ${file}: one critical finding at line 1`, async () => {
      expect(await reported({ [file]: assertion })).toEqual([[file, EVAL, 1, 'critical']]);
    });
  }
});
