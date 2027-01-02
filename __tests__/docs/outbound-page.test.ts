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
 *
 * R4 is read against the events the three commands build. A scan of a local
 * folder is sent without a `package`: the row lists the keys of each event
 * and no other, and the section keeps no entry for a package field, no
 * `scan_ping` event and no send at ten events, which the code no longer has.
 */
import { describe, it, expect } from 'vitest';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import ts from 'typescript';
import {
  checkSharePayload,
  detectContributionEvent,
  secureContributionEvent,
  soulContributionEvent,
} from '../../src/registry/submissions';
import { emitFindings } from '../../src/hardening/finding-emit';
import { settledOutcome } from '../../src/hardening/settled-outcome';
import type { ScanResult } from '../../src/hardening/security-check';
import type { DetectResult } from '../../src/scanner/detect';
import type { SoulScanResult } from '../../src/soul';
import type { ContributionEvent } from '../../src/telemetry/contribute';
import type { PendingScan } from '../../src/telemetry/pending-scans';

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

// R6 is read against the body `check` sent in a real run, as the contract
// suite (__tests__/registry/outbound-check-detect-contract.test.ts) recorded
// it, against the body `checkSharePayload` builds for an entry an earlier
// version queued, and against the three places in src/cli.ts that share.
describe('the page says what the `check` share sends, and what stops it', () => {
  const RECORDED = JSON.parse(
    readFileSync(path.join(ROOT, '__tests__', 'fixtures', 'outbound-bodies', 'check-detect.json'), 'utf8'),
  ) as Record<string, string>;
  const SHARE_KEYS = ['check: failed share', 'check: retried share', 'check: own share after the retry'];
  // The recording writes the scan's duration as `<n>`; no share has one.
  const shares = SHARE_KEYS.map((k) => JSON.parse(RECORDED[k]) as Record<string, unknown> & { findings: Record<string, unknown>[] });

  /** A share as a version before this one queued it: message text, no version, no ecosystem. */
  const QUEUED_EARLIER: PendingScan = {
    name: 'example-pkg',
    score: 69,
    maxScore: 100,
    projectType: 'library',
    toolVersion: '0.0.1',
    scanTimestamp: '2026-10-02T03:04:05.000Z',
    findings: [{
      checkId: 'DEP-004',
      name: 'Dangerous npm Scripts',
      severity: 'critical',
      passed: false,
      message: 'package.json runs a script on install',
      category: 'dependencies',
    }],
  };

  /** The names in backticks in `text`, in order. */
  const ticked = (text: string): string[] => [...text.matchAll(/`([A-Za-z]+)`/g)].map((m) => m[1]);

  const row = requestRows(PAGE).get('R6') ?? [];
  const fieldsCell = row[REQUEST_COLUMNS.indexOf('Fields sent')] ?? '';
  const switchCell = row[REQUEST_COLUMNS.indexOf('Switch')] ?? '';
  const [topCell = '', findingCell = ''] = fieldsCell.split('per finding:');

  const sectionStart = PAGE.indexOf('\n### R6:');
  const section = PAGE.slice(sectionStart, PAGE.indexOf('\n### ', sectionStart + 1));
  const [fieldList = '', resend = ''] = section.split('\n**Resend.**');

  it('reads a share with a version, an ecosystem and a finding from the recording', () => {
    expect(sectionStart).toBeGreaterThan(-1);
    expect(shares.length).toBe(3);
    for (const share of shares) {
      expect(typeof share.version).toBe('string');
      expect(typeof share.ecosystem).toBe('string');
      expect(share.findings.length).toBeGreaterThan(0);
    }
  });

  it('the R6 row names every field of the recorded share, and no other', () => {
    for (const share of shares) {
      const top = Object.keys(share).filter((k) => k !== 'findings');
      expect(ticked(topCell).sort()).toEqual(top.sort());
      for (const finding of share.findings) {
        expect(ticked(findingCell).sort()).toEqual(Object.keys(finding).sort());
      }
    }
  });

  it('the R6 field list has an entry for every field of the recorded share', () => {
    const entries = ticked(fieldList);
    for (const share of shares) {
      for (const key of [...Object.keys(share), ...Object.keys(share.findings[0])]) {
        expect(entries, `\`${key}\` is in the field list of R6`).toContain(key);
      }
    }
  });

  it('the page says `message` is sent empty, as it is in a new share and in one queued earlier', () => {
    for (const share of shares) for (const f of share.findings) expect(f.message).toBe('');
    for (const f of checkSharePayload(QUEUED_EARLIER).findings) expect(f.message).toBe('');
    expect(fieldsCell).toMatch(/`message`, always empty/);
    expect(fieldList).toContain('`message` is always the empty text');
    expect(fieldList).not.toMatch(/message is the check's sentence/);
    expect(resend).toMatch(/every `message` empty/);
  });

  it('the page says a share queued by an earlier version is sent without `version` and `ecosystem`', () => {
    const sent = checkSharePayload(QUEUED_EARLIER);
    expect(Object.keys(sent)).not.toContain('version');
    expect(Object.keys(sent)).not.toContain('ecosystem');
    expect(resend).toMatch(/without a `version` and an `ecosystem`/);
  });

  it('the page says `--no-registry` and `--offline` stop the share and the resend, as every share in src/cli.ts reads the flag', () => {
    const cli = readFileSync(path.join(SRC, 'cli.ts'), 'utf8').split('\n');
    const calls = cli.map((line, i) => (/\bawait shareCheckScan\(/.test(line) ? i : -1)).filter((i) => i !== -1);
    expect(calls.length).toBe(3);
    for (const at of calls) {
      const guard = cli.slice(at - 2, at).join('\n');
      expect(guard, `the share at src/cli.ts:${at + 1} reads the flag`).toContain('if (options.registry !== false && isContributeEnabled()) {');
    }
    // `--offline` is the same flag, and the only caller of the resend is the share.
    expect(cli.filter((l) => l.trim() === 'if (options.offline) options.registry = false;').length).toBeGreaterThan(0);
    const resendCalls = cli.filter((l) => /\bflushPendingScans\(\)/.test(l) && !/^async function /.test(l));
    expect(resendCalls.map((l) => l.trim())).toEqual(['await flushPendingScans();']);

    expect(switchCell).toContain('`--no-registry`');
    expect(switchCell).toContain('`--offline`');
    expect(section).not.toMatch(/does not stop this share/);
    expect(fieldList).toMatch(/`--no-registry` or `--offline`[^.]*sends neither/);
    expect(resend).toMatch(/`--no-registry` or `--offline`[^.]*stay/);
  });
});

// R4 is read against the event each of the three commands builds, with the
// builders src/cli.ts hands to `handleContribution`. Nothing is sent, queued
// or run here: the events are built from results written below.
describe('the page says what a contribution event of a local scan holds', () => {
  const draft = (checkId: string, severity: string, passed: boolean) => ({
    checkId,
    name: checkId,
    description: `fixture ${checkId}`,
    category: 'config',
    severity: severity as never,
    passed,
    message: 'x',
    fixable: false,
  });

  /** A `secure` result with a completed check count, a clamped score and a check set aside: the fullest event. */
  const SECURE_RESULT = {
    timestamp: new Date('2026-12-27T03:04:05.000Z'),
    platform: 'test',
    projectType: 'library',
    findings: emitFindings([draft('ENV-001', 'high', false), draft('GIT-001', 'low', true)]),
    score: 61,
    maxScore: 100,
    rawScore: 74,
    scoreClamped: true,
    suppressed: [{ checkId: 'CONFIG-004', name: 'Leaky env', category: 'config', severity: 'critical', count: 1, suppressedBy: '--ignore' }],
    coverage: {
      filesExamined: 12,
      executions: [{ method: 'a', prefixes: [], completed: true, filesRead: 3, pathsInspected: 3 }],
      truncations: [],
      unreadableInputs: { count: 0, codes: {}, directories: 0 },
    },
  } as unknown as ScanResult;

  const SOUL_RESULT = {
    score: 50,
    domains: [{
      domain: 'Trust Hierarchy',
      domainId: 1,
      controls: [
        { id: 'SOUL-TH-001', name: 'Trust chain', domain: 'Trust Hierarchy', keywords: [], passed: true },
        { id: 'SOUL-TH-002', name: 'Conflict resolution', domain: 'Trust Hierarchy', keywords: [], passed: false },
      ],
      passed: 1,
      total: 2,
      percentage: 50,
    }],
  } as unknown as SoulScanResult;

  const DETECT_RESULT = {
    scanTimestamp: '2026-12-27T03:04:05.000Z',
    findings: [{ severity: 'high' }, { severity: 'low' }],
    summary: { governanceScore: 40 },
  } as unknown as DetectResult;

  const EVENTS: Array<[string, ContributionEvent | null]> = [
    ['secure', secureContributionEvent(SECURE_RESULT, settledOutcome(SECURE_RESULT, 1), 1200)],
    ['scan-soul', soulContributionEvent(SOUL_RESULT, 300, new Date('2026-12-27T03:04:05.000Z'))],
    ['detect', detectContributionEvent(DETECT_RESULT, 90)],
  ];

  /** The line of the R4 request row. */
  const r4Line = (page: string): string => split(page).requests.split('\n').find((l) => cells(l)?.[0] === 'R4') ?? '';

  /** The names in backticks the R4 row gives after "per event:". */
  function r4EventNames(page: string): string[] {
    const fields = (cells(r4Line(page)) ?? [])[REQUEST_COLUMNS.indexOf('Fields sent')] ?? '';
    const perEvent = fields.split('per event:')[1] ?? '';
    return [...perEvent.matchAll(/`([A-Za-z]+)`/g)].map((m) => m[1]);
  }

  /** What the R4 row says an event holds and `event` does not, and what `event` holds and the row does not say. */
  function r4RowAgainst(page: string, event: ContributionEvent): { notInEvent: string[]; notInRow: string[] } {
    const row = r4EventNames(page);
    const keys = Object.keys(event);
    return { notInEvent: row.filter((n) => !keys.includes(n)), notInRow: keys.filter((k) => !row.includes(k)) };
  }

  /** The text of the R4 section: from its heading to the next one. */
  function r4Section(page: string): string {
    const start = page.indexOf('\n### R4:');
    if (start === -1) return '';
    return page.slice(start, page.indexOf('\n### ', start + 1));
  }

  /** What the R4 section of `page` still says that the code no longer does. */
  function staleInR4Section(page: string): string[] {
    const section = r4Section(page);
    return [
      ...(section.match(/`package\.(?!json`)[A-Za-z.]*`?/g) ?? []),
      ...(section.match(/scan_ping/g) ?? []),
      ...(section.match(/ten events/gi) ?? []),
    ];
  }

  it('builds an event for each of the three commands, and none has a `package`', () => {
    expect(EVENTS.map(([command]) => command)).toEqual(['secure', 'scan-soul', 'detect']);
    for (const [command, event] of EVENTS) {
      expect(event, `${command} builds an event`).not.toBeNull();
      expect(Object.keys(event ?? {}), `the ${command} event`).not.toContain('package');
      expect(JSON.stringify(event), `the ${command} event`).not.toContain('"package"');
    }
  });

  it.each(EVENTS)('the R4 row names every key of the %s event, and no other', (_command, event) => {
    const names = r4EventNames(PAGE);
    expect(names.length).toBeGreaterThan(0);
    expect(new Set(names).size).toBe(names.length);
    expect(names).not.toContain('package');
    expect(r4RowAgainst(PAGE, event as ContributionEvent)).toEqual({ notInEvent: [], notInRow: [] });
    expect([...names].sort()).toEqual(Object.keys(event as ContributionEvent).sort());
  });

  it('the R4 row says the health request is made only with the contribution setting on', () => {
    const endpoint = (cells(r4Line(PAGE)) ?? [])[REQUEST_COLUMNS.indexOf('Endpoint')] ?? '';
    expect(endpoint).toContain('`POST <Registry>/api/v1/contribute`');
    expect(endpoint).toMatch(/with the contribution setting on, `GET <Registry>\/health`/);
  });

  it('the R4 section names the two builders and keeps no package entry, no `scan_ping` and no send at ten events', () => {
    const section = r4Section(PAGE);
    expect(section).toContain('`buildLocalScanEvent`');
    expect(section).toContain('`detectContributionEvent`');
    expect(staleInR4Section(PAGE)).toEqual([]);
    expect(section).not.toContain('The project name is.');
    expect(section).not.toMatch(/heartbeat/i);
  });

  it('the R4 section gives both values of `contributorToken`, the fixed one without its word', () => {
    const section = r4Section(PAGE);
    expect(section).toContain('With the contribution setting on: a SHA-256 hash of your host name, your user name and a random value');
    expect(section).toContain('With `--contribute` and the contribution setting not on: a fixed word, the same for everyone.');
  });

  // The reading is only as good as what it catches. Each case puts back, in a
  // copy of the page, something the page said before, and the same reading
  // that passes above names it.
  it.each(EVENTS)('a page with `package` back in the R4 row fails against the %s event, naming it', (_command, event) => {
    const line = r4Line(PAGE);
    const planted = PAGE.replace(line, line.replace('`timestamp`, `scanSummary`', '`timestamp`, `package`, `scanSummary`'));
    expect(planted).not.toBe(PAGE);
    expect(r4EventNames(planted)).toContain('package');
    expect(r4RowAgainst(planted, event as ContributionEvent)).toEqual({ notInEvent: ['package'], notInRow: [] });
  });

  it.each([
    ['a `package.name` entry', '  - `package.name`: the project name, by the rule at the top of this page.', ['`package.name`']],
    ['a `scan_ping` event', 'The heartbeat event has `type: scan_ping`.', ['scan_ping']],
    ['a send at ten events', 'The queue is sent when it holds ten events.', ['ten events']],
  ])('a page with %s back in the R4 section fails, naming it', (_label, sentence, found) => {
    const planted = PAGE.replace('\n### R5:', `\n${sentence}\n\n### R5:`);
    expect(planted).not.toBe(PAGE);
    expect(staleInR4Section(planted)).toEqual(found);
  });

  it('a `package.json` named in the R4 section is not read as a package entry', () => {
    const planted = PAGE.replace('\n### R5:', '\nNo `package.json` is read for it.\n\n### R5:');
    expect(planted).not.toBe(PAGE);
    expect(staleInR4Section(planted)).toEqual([]);
  });
});
