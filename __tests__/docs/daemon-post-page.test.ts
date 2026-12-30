/**
 * docs/what-leaves-your-machine.md, section "Requests that stay on this
 * machine", says what the semantic layer sends the NanoMind daemon: how many
 * characters of a file's text, that the text is sent as written, and the
 * address it is sent to.
 *
 * The figure and the address are read from a request, not typed here. The
 * compiler is built as the scan builds it, with no `daemonUrl`, and compiles a
 * text longer than one request carries; `fetch` is replaced with a stub that
 * records the one request made. The length of the recorded `input` is the
 * figure and the origin of the recorded URL is the address.
 * __tests__/nanomind-core/daemon-post-pinned.test.ts pins the same request,
 * byte for byte, against a server.
 *
 * The page's two sentences about the address (no flag or variable of the
 * command line tool changes it; `NANOMIND_URL` belongs to the analyst) are
 * held to the source: the files under src whose code names `daemonUrl`, and
 * the files whose code names `NANOMIND_URL`. Comments are not code and are
 * not counted.
 */
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import ts from 'typescript';

// The daemon is asked only when the two local tiers have no confident answer.
// Everything else in the module is real.
vi.mock('../../src/nanomind-core/inference/tme-classifier', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../src/nanomind-core/inference/tme-classifier')>()),
  getTMEClassifier: () => ({
    classifyAsync: async () => ({
      intentClass: 'benign',
      attackClass: 'none',
      confidence: 0.2,
      topClasses: [],
    }),
  }),
}));

import { SemanticCompiler } from '../../src/nanomind-core/compiler/semantic-compiler';

const ROOT = path.resolve(__dirname, '..', '..');
const SRC = path.join(ROOT, 'src');
const PAGE = readFileSync(path.join(ROOT, 'docs', 'what-leaves-your-machine.md'), 'utf8');

const SECTION_HEADING = '## Requests that stay on this machine';
/** The words that open the paragraph about the semantic layer's request. */
const LEAD = '**What the semantic layer sends.**';

/** The bullet the section held before it said what the request carries. */
const SECTION_BEFORE = [
  SECTION_HEADING,
  '',
  '- The semantic layer and the `--deep` simulation ask a NanoMind daemon at `http://127.0.0.1:47200` when one is running, '
    + 'and the simulation can use Ollama at `http://127.0.0.1:11434`. They receive the text of the files being analysed. '
    + '`NANOMIND_URL` replaces the first address for the analyst; if you set it to another host, that text goes there.',
  '- `trust --grant` talks to the Secretless broker over a local socket.',
  '',
].join('\n');

/** The text under `SECTION_HEADING`, up to the next heading of its level. */
function sectionOf(page: string): string {
  const start = page.indexOf(`${SECTION_HEADING}\n`);
  if (start === -1) return '';
  const end = page.indexOf('\n## ', start + SECTION_HEADING.length);
  return end === -1 ? page.slice(start) : page.slice(start, end);
}

/** The section from `LEAD` on: the paragraph and the list that say what the request carries. */
function postTextOf(page: string): string {
  const section = sectionOf(page);
  const at = section.indexOf(LEAD);
  return at === -1 ? '' : section.slice(at);
}

/** `4096` as the page writes it: `4,096`. */
const grouped = (n: number): string => String(n).replace(/\B(?=(\d{3})+$)/g, ',');

interface Sent {
  /** The most characters of a file one request carries. */
  limit: number;
  /** Scheme, host and port the request went to. */
  origin: string;
  /** The whole URL of the request. */
  url: string;
}

/** What the page has to state, by name, for the request `sent`. */
function statements(sent: Sent): Array<{ name: string; text: string }> {
  return [
    { name: 'the figure', text: `the first ${grouped(sent.limit)} characters of the file's text` },
    { name: 'as written', text: 'as written, credential values included' },
    { name: 'the address', text: `\`POST ${sent.url}\`` },
    { name: 'loopback', text: 'the loopback address of this machine' },
  ];
}

/** The names of the statements `page` does not make about the request `sent`. */
function missingFrom(page: string, sent: Sent): string[] {
  const text = postTextOf(page);
  return statements(sent).filter((s) => !text.includes(s.text)).map((s) => s.name);
}

/** Every `.ts` file under `dir`, relative to the repository root. */
function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...sourceFiles(full));
    else if (entry.name.endsWith('.ts')) out.push(path.relative(ROOT, full).split(path.sep).join('/'));
  }
  return out.sort();
}

/** True when the code of `text`, comments apart, has `name` as an identifier or as a string. */
function codeNames(text: string, name: string): boolean {
  if (!text.includes(name)) return false;
  const sf = ts.createSourceFile('f.ts', text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  let found = false;
  const visit = (n: ts.Node): void => {
    if ((ts.isIdentifier(n) || ts.isStringLiteralLike(n)) && n.text === name) found = true;
    if (!found) ts.forEachChild(n, visit);
  };
  visit(sf);
  return found;
}

const CONTENT = 'garden path '.repeat(1000);
const requests: Array<{ url: string; input: string }> = [];
let sent: Sent;

beforeAll(async () => {
  const stub = vi.spyOn(globalThis, 'fetch').mockImplementation(async (target, init) => {
    const body = JSON.parse(String(init?.body)) as { input: string };
    requests.push({ url: String(target), input: body.input });
    return new Response(JSON.stringify({ result: 'benign', confidence: 0.1 }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  });
  try {
    // No `daemonUrl`: the address is the one a scan uses.
    const compiler = new SemanticCompiler({
      useNanoMind: true,
      neuralClassifier: { load: () => false, classify: () => ({ intentClass: 'benign', confidence: 0 }) },
    });
    await compiler.compile(CONTENT, 'notes.md');
  } finally {
    stub.mockRestore();
  }
  const first = requests[0];
  sent = {
    limit: first ? first.input.length : 0,
    origin: first ? new URL(first.url).origin : '',
    url: first ? first.url : '',
  };
});

afterAll(() => {
  vi.restoreAllMocks();
});

describe('the request the page describes', () => {
  it('is one request, to the loopback address, holding the start of the text as written', () => {
    expect(requests).toHaveLength(1);
    expect(new URL(sent.url).hostname).toBe('127.0.0.1');
    expect(sent.limit).toBeGreaterThan(0);
    expect(sent.limit).toBeLessThan(CONTENT.length);
    expect(requests[0].input).toBe(CONTENT.slice(0, sent.limit));
  });
});

describe('docs/what-leaves-your-machine.md says what the semantic layer sends the daemon', () => {
  it('has the section and the paragraph', () => {
    expect(sectionOf(PAGE)).not.toBe('');
    expect(postTextOf(PAGE), `the section "${SECTION_HEADING}" has a paragraph that starts ${LEAD}`).not.toBe('');
  });

  it('states the number of characters, that the text is sent as written, and the loopback address', () => {
    expect(missingFrom(PAGE, sent)).toEqual([]);
  });

  it('says a library caller that passes another `daemonUrl` sends the text there', () => {
    expect(postTextOf(PAGE)).toMatch(/passes another `daemonUrl`[^.]*sends that text to the address it passes/);
  });

  // The rule is only as good as what it catches: the section as it was, and
  // the page of today with one statement taken away, are each reported.
  it('the section as it was before fails on every statement', () => {
    const before = PAGE.replace(sectionOf(PAGE), SECTION_BEFORE);
    expect(before).not.toBe(PAGE);
    expect(sectionOf(before)).toBe(SECTION_BEFORE);
    expect(missingFrom(before, sent)).toEqual(['the figure', 'as written', 'the address', 'loopback']);
  });

  it.each(['the figure', 'as written', 'the address', 'loopback'])('a page without %s fails on it', (name) => {
    const statement = statements(sent).find((s) => s.name === name);
    expect(statement).toBeDefined();
    const without = PAGE.replace(sectionOf(PAGE), sectionOf(PAGE).split(statement!.text).join(''));
    expect(without).not.toBe(PAGE);
    expect(missingFrom(without, sent)).toEqual([name]);
  });

  it('a statement made outside the section does not count', () => {
    const elsewhere = PAGE.replace(sectionOf(PAGE), SECTION_BEFORE) + `\n${postTextOf(PAGE)}\n`;
    expect(missingFrom(elsewhere, sent)).toEqual(['the figure', 'as written', 'the address', 'loopback']);
  });
});

describe('the address is as the page says', () => {
  it('a name in a comment is not read as code, and a name in code is', () => {
    expect(codeNames('// passes another `daemonUrl`\nexport const a = 1;\n', 'daemonUrl')).toBe(false);
    expect(codeNames('export const a = { daemonUrl: 1 };\n', 'daemonUrl')).toBe(true);
    expect(codeNames("export const a = process.env['NANOMIND_URL'];\n", 'NANOMIND_URL')).toBe(true);
  });

  const files = sourceFiles(SRC).map((f) => ({ f, text: readFileSync(path.join(ROOT, f), 'utf8') }));

  it('no code under src but the compiler and its types names `daemonUrl`, so no command passes one', () => {
    expect(files.filter(({ text }) => codeNames(text, 'daemonUrl')).map(({ f }) => f)).toEqual([
      'src/nanomind-core/compiler/semantic-compiler.ts',
      'src/nanomind-core/types.ts',
    ]);
    expect(postTextOf(PAGE)).toContain('No flag and no environment variable of `hackmyagent` changes it');
  });

  it('`NANOMIND_URL` is read by the analyst alone', () => {
    expect(files.filter(({ text }) => codeNames(text, 'NANOMIND_URL')).map(({ f }) => f)).toEqual([
      'src/semantic/nanomind-analyzer.ts',
    ]);
    expect(sectionOf(PAGE)).toContain('`NANOMIND_URL` replaces the first address for the analyst');
    expect(postTextOf(PAGE)).toContain('`NANOMIND_URL` does not change it');
  });
});
