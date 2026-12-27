/**
 * docs/what-leaves-your-machine.md lists every request the tool makes, one
 * row each: command, endpoint, default, switch, fields, what comes back.
 *
 * The README's data section covered usage telemetry and one sentence on
 * sharing. The lookup `check` makes by default, the contributor token and the
 * heartbeat, the classifier stats with their content hashes, the narrative's
 * file, line and length of each secret, and the resend of a failed share were
 * in no document, and docs/commands.md described `--publish` with one
 * adjective in place of its fields.
 *
 * The census (__tests__/registry/outbound-payload-census.test.ts) keeps the
 * list of functions that put a payload on the wire, queue one or build one.
 * This suite reads that list from the census's own source and fails when a
 * name on it has no row in the page's sender table, when a sender row points
 * at a request row the page does not have, and when the sender table names a
 * function the census does not. A sender added to the census therefore needs
 * a row here before it merges.
 *
 * It also holds the removal of src/telemetry/nanomind-feedback.ts, whose
 * senders posted the text of a scanned file and had no caller: the file is
 * gone, nothing under src names it, and the names the page marks as making
 * no request are called nowhere under src.
 */
import { describe, it, expect } from 'vitest';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import ts from 'typescript';

const ROOT = path.resolve(__dirname, '..', '..');
const PAGE_PATH = path.join(ROOT, 'docs', 'what-leaves-your-machine.md');
const CENSUS_PATH = path.join(ROOT, '__tests__', 'registry', 'outbound-payload-census.test.ts');
const SRC = path.join(ROOT, 'src');

const PAGE = readFileSync(PAGE_PATH, 'utf8');
const CENSUS = readFileSync(CENSUS_PATH, 'utf8');

/** The columns a request row has, in order. */
const REQUEST_COLUMNS = ['Row', 'Command', 'Endpoint', 'Default', 'Switch', 'Fields sent', 'What comes back'];

/** The heading the sender table sits under. */
const SENDER_HEADING = '## Sender functions';

/** The string literals of `const SENDERS = new Set([...])` in the census's source. */
function censusSenders(source: string): string[] {
  const sf = ts.createSourceFile('census.ts', source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  let names: string[] | undefined;
  const visit = (n: ts.Node): void => {
    if (
      ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.name.text === 'SENDERS'
      && n.initializer && ts.isNewExpression(n.initializer)
    ) {
      const list = n.initializer.arguments?.[0];
      if (list && ts.isArrayLiteralExpression(list)) {
        names = list.elements.filter(ts.isStringLiteral).map((e) => e.text);
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  if (!names) throw new Error('the census no longer declares `const SENDERS = new Set([...])`');
  return names;
}

/** The cells of a markdown table line, or undefined when the line is not a table row. */
function cells(line: string): string[] | undefined {
  const t = line.trim();
  if (!t.startsWith('|') || !t.endsWith('|')) return undefined;
  return t.slice(1, -1).split('|').map((c) => c.trim());
}

/** The page's text before and after the sender table's heading. */
function split(page: string): { requests: string; senders: string } {
  const at = page.indexOf(`\n${SENDER_HEADING}\n`);
  if (at === -1) return { requests: page, senders: '' };
  return { requests: page.slice(0, at), senders: page.slice(at) };
}

/** Request rows by id (`R1`, `R2`, ...): the cells of each. */
function requestRows(page: string): Map<string, string[]> {
  const rows = new Map<string, string[]>();
  for (const line of split(page).requests.split('\n')) {
    const c = cells(line);
    if (c && /^R\d+$/.test(c[0])) rows.set(c[0], c);
  }
  return rows;
}

/** Sender rows: the function name, and the text of its second cell. */
function senderRows(page: string): Map<string, string> {
  const rows = new Map<string, string>();
  for (const line of split(page).senders.split('\n')) {
    const c = cells(line);
    const name = c?.[0].match(/^`([A-Za-z_$][\w$]*)`$/)?.[1];
    if (c && name) rows.set(name, c[1] ?? '');
  }
  return rows;
}

/** The census names with no row in the page's sender table. */
function sendersMissingFromPage(page: string, names: readonly string[]): string[] {
  const rows = senderRows(page);
  return names.filter((n) => !rows.has(n));
}

/** Every `.ts` file under `dir`. */
function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...sourceFiles(full));
    else if (entry.name.endsWith('.ts')) out.push(full);
  }
  return out;
}

const SENDERS = censusSenders(CENSUS);

describe('docs/what-leaves-your-machine.md is held to the census sender list', () => {
  it('reads the sender names from the census source', () => {
    expect(SENDERS.length).toBeGreaterThan(20);
    expect(new Set(SENDERS).size).toBe(SENDERS.length);
    for (const known of ['publishScanResults', 'queueClassificationStat', 'wireNarrativePublish', 'shareCheckScan', 'track']) {
      expect(SENDERS).toContain(known);
    }
  });

  it('has a sender row for every name in the census list', () => {
    expect(
      sendersMissingFromPage(PAGE, SENDERS),
      `add a row under "${SENDER_HEADING}" for each, and a request row for what it sends`,
    ).toEqual([]);
  });

  it('names no sender the census does not list', () => {
    const stale = [...senderRows(PAGE).keys()].filter((n) => !SENDERS.includes(n));
    expect(stale, 'a sender on the page is also in the census list').toEqual([]);
  });

  it('points every sender at request rows the page has, or says it makes no request', () => {
    const requests = requestRows(PAGE);
    const bad: string[] = [];
    for (const [name, where] of senderRows(PAGE)) {
      const ids = where.match(/\bR\d+\b/g) ?? [];
      if (ids.length === 0 && !/^no request\b/.test(where)) bad.push(`${name}: names no request row`);
      if (ids.length > 0 && /no request/.test(where)) bad.push(`${name}: names a row and says it makes no request`);
      for (const id of ids) if (!requests.has(id)) bad.push(`${name}: ${id} is not a request row`);
    }
    expect(bad).toEqual([]);
  });

  it('gives every request row its command, endpoint, default, switch, fields and what comes back', () => {
    const header = PAGE.split('\n').map(cells).filter((c) => c?.[0] === 'Row');
    expect(header.length).toBeGreaterThan(0);
    for (const h of header) expect(h).toEqual(REQUEST_COLUMNS);
    const requests = requestRows(PAGE);
    expect(requests.size).toBeGreaterThan(10);
    for (const [id, row] of requests) {
      expect(row.length, `${id} has ${REQUEST_COLUMNS.length} cells`).toBe(REQUEST_COLUMNS.length);
      row.forEach((cell, i) => expect(cell, `${id}: ${REQUEST_COLUMNS[i]} is filled in`).not.toBe(''));
    }
  });

  it('writes every request row id once', () => {
    const ids = split(PAGE).requests.split('\n').map(cells).map((c) => c?.[0]).filter((c): c is string => !!c && /^R\d+$/.test(c));
    expect(ids.length).toBe(new Set(ids).size);
  });

  // The rule is only as good as what it catches. Each case takes one sender
  // away from a copy of the page, or adds one to a copy of the census, and
  // the same reading that passes above reports exactly that name.
  it.each(SENDERS)('a page without the row for %s fails', (name) => {
    const without = PAGE.split('\n').filter((line) => cells(line)?.[0] !== `\`${name}\``).join('\n');
    expect(without).not.toBe(PAGE);
    expect(sendersMissingFromPage(without, SENDERS)).toEqual([name]);
  });

  it('a sender added to the census list fails until the page has a row for it', () => {
    const grown = CENSUS.replace("'publishScanResults',", "'publishScanResults',\n  'plantedSender',");
    expect(grown).not.toBe(CENSUS);
    const names = censusSenders(grown);
    expect(names).toContain('plantedSender');
    expect(sendersMissingFromPage(PAGE, names)).toEqual(['plantedSender']);
    const withRow = `${PAGE}\n| \`plantedSender\` | R1 |\n`;
    expect(sendersMissingFromPage(withRow, names)).toEqual([]);
  });

  it('a sender named only in prose, outside the sender table, does not count as listed', () => {
    const prose = `${split(PAGE).requests}\n${SENDER_HEADING}\n\nSender: \`publishScanResults\`.\n`;
    expect(sendersMissingFromPage(prose, ['publishScanResults'])).toEqual(['publishScanResults']);
  });
});

describe('the sender that posted the text of a scanned file is removed', () => {
  it('src/telemetry/nanomind-feedback.ts is gone and nothing under src names it', () => {
    expect(existsSync(path.join(SRC, 'telemetry', 'nanomind-feedback.ts'))).toBe(false);
    const naming = sourceFiles(SRC).filter((f) => readFileSync(f, 'utf8').includes('nanomind-feedback'));
    expect(naming.map((f) => path.relative(ROOT, f))).toEqual([]);
  });

  it('a sender the page marks as making no request is called nowhere under src', () => {
    const removed = [...senderRows(PAGE)].filter(([, where]) => /^no request\b/.test(where)).map(([name]) => name);
    expect(removed.sort()).toEqual(['confirmClassification', 'correctClassification', 'handleSoulContribution', 'submitFeedback']);
    const files = sourceFiles(SRC).map((f) => ({ f, text: readFileSync(f, 'utf8') }));
    const found: string[] = [];
    for (const name of removed) {
      const call = new RegExp(`\\b${name}\\s*\\(`);
      for (const { f, text } of files) if (call.test(text)) found.push(`${name} in ${path.relative(ROOT, f)}`);
    }
    expect(found).toEqual([]);
  });
});

describe('the docs say what is sent', () => {
  const README = readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  const COMMANDS = readFileSync(path.join(ROOT, 'docs', 'commands.md'), 'utf8');

  it('the README links the page from its Telemetry section', () => {
    const start = README.indexOf('\n## Telemetry\n');
    expect(start).toBeGreaterThan(-1);
    const rest = README.slice(start + 1);
    const section = rest.slice(0, rest.indexOf('\n## ', 1));
    expect(section).toContain('](docs/what-leaves-your-machine.md)');
  });

  it('docs/commands.md lists the fields of --publish and links the page', () => {
    const publish = COMMANDS.split('\n').filter((l) => l.includes('--publish'));
    expect(publish.length).toBeGreaterThan(0);
    for (const line of publish) expect(line).not.toMatch(/anonymi[sz]ed|anonymous/i);
    expect(COMMANDS).toContain('**What `--publish` sends.**');
    expect(COMMANDS).toContain('](what-leaves-your-machine.md)');
  });

  it('the page describes fields and uses none of the words that stand in for them', () => {
    const words = PAGE.match(/\b(anonymous|anonymi[sz]ed|prevents|guarantees|compliant)\b/gi) ?? [];
    expect(words).toEqual([]);
  });

  it('the page says the project name falls back to the scanned folder\'s own name', () => {
    expect(PAGE).toContain("the name sent is **the scanned folder's own name**");
  });
});
