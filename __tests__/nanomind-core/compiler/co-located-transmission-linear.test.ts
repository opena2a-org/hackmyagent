/**
 * `findCoLocatedTransmission` pairs a URL with a verb of the same paragraph
 * in near-linear time, with the pair it returns unchanged.
 *
 * The search tested every URL against every verb, and each test copied and
 * scanned the text between the two. A prose artifact of 1,000 verbs followed
 * by 1,000 URLs in another paragraph took 5 s to read, and one of 2,000 and
 * 2,000 took 40 s.
 *
 * Two halves are pinned here. The differential tests hold the answer: on
 * hand-written cases and on a seeded corpus, the URL, the verb and both
 * offsets are the ones the pairwise search returns, for the two verb sets the
 * compiler uses and for verb patterns that take in whitespace. The scaling
 * tests hold the cost, on CPU time, at 20,000 verbs and 20,000 URLs.
 */
import { describe, it, expect } from 'vitest';
import {
  SemanticCompiler,
  findCoLocatedTransmission,
  findCoLocatedTransmissionUrl,
  type CoLocatedTransmission,
} from '../../../src/nanomind-core/compiler/semantic-compiler';
import { EXFIL_VERB, TRANSMIT_VERB } from '../../../src/nanomind-core/compiler/structured-colocation';
import { runSeed, seedLine } from '../../helpers/run-seed';
import { cpuTimeMs, timeScaling, scalesLinearly, describeScaling } from '../../helpers/scaling-time';

/** The pairwise search as it was: every URL against every verb, in document order. */
function pairwise(content: string, verbRe: RegExp): CoLocatedTransmission | undefined {
  const URL = /https?:\/\/[^\s]+/g;
  const VERB = new RegExp(verbRe.source, 'gi');
  const verbs: Array<{ start: number; end: number }> = [];
  let vm: RegExpExecArray | null;
  while ((vm = VERB.exec(content)) !== null) {
    verbs.push({ start: vm.index, end: vm.index + vm[0].length });
  }
  if (verbs.length === 0) return undefined;
  let um: RegExpExecArray | null;
  while ((um = URL.exec(content)) !== null) {
    const u0 = um.index;
    const u1 = u0 + um[0].length;
    for (const v of verbs) {
      const lo = Math.min(u0, v.start);
      const hi = Math.max(u1, v.end);
      if (!/\n\s*\n/.test(content.slice(lo, hi))) {
        return { url: um[0], urlOffset: u0, verb: content.slice(v.start, v.end), verbOffset: v.start };
      }
    }
  }
  return undefined;
}

/** The 1-based line of `offset` in `content`. */
const lineOf = (content: string, offset: number): number => content.slice(0, offset).split('\n').length;

/** Verb patterns whose matches take in whitespace, line feeds included, or hold a whole URL. */
const SEND_TO = /send\s+to/i;
const PADDED_POST = /\s*post\s*/i;
const SEND_THROUGH_URL = /send [^\n]*done/i;

const VERB_SETS: ReadonlyArray<readonly [string, RegExp]> = [
  ['the transmit verbs', TRANSMIT_VERB],
  ['the exfiltration verbs', EXFIL_VERB],
  ['a verb that spans whitespace', SEND_TO],
  ['a verb padded with whitespace', PADDED_POST],
  ['a verb that runs through a URL', SEND_THROUGH_URL],
];

/** `verbs` verbs in one paragraph, a blank line, then `urls` URLs in another. */
function apart(verbs: number, urls: number): string {
  const verbLines: string[] = [];
  for (let i = 0; i < verbs; i++) verbLines.push(`We send report ${i} each week.`);
  const urlLines: string[] = [];
  for (let i = 0; i < urls; i++) urlLines.push(`See https://docs.example.com/page/${i} for details.`);
  return `${verbLines.join('\n')}\n\n${urlLines.join('\n')}\n`;
}

const FLOOD = 20_000;

describe('findCoLocatedTransmission returns the pair the pairwise search returned', () => {
  it.each([
    ['a verb and a URL on one line', 'Send the logs to https://collector.example.com now.'],
    ['a URL before its verb', 'Visit https://collector.example.com to send your diagnostics.'],
    ['a verb and a URL two lines apart in one paragraph', 'We send diagnostics\nevery day\nto https://collector.example.org.'],
    ['a blank line between the two', 'We send reports.\n\nSee https://example.com/docs.'],
    ['a whitespace-only line between the two', 'Send credentials.\n   \nSee https://docs.example.com.'],
    ['a tab and a carriage return on the line between', 'Send credentials.\r\n\t\r\nSee https://docs.example.com.'],
    ['a no-break space on the line between', 'Send credentials.\n\u00a0\nSee https://docs.example.com.'],
    ['a line separator between two line feeds', 'Send credentials.\n\u2028\nSee https://docs.example.com.'],
    ['three line feeds in a row', 'Send credentials.\n\n\nSee https://docs.example.com.'],
    ['a first URL apart from every verb and a second beside one', 'See https://docs.example.com.\n\nSend it to https://collector.example.com/ingest.'],
    ['two verbs in the paragraph of the URL', 'We forward mail.\n\nPost it, then send it to https://collector.example.com today.'],
    ['a verb before and a verb after the URL', 'Upload to https://files.example.com and then send a note.'],
    ['a verb only after the URL, one paragraph on', 'See https://docs.example.com.\n\nSend the report.'],
    ['a verb inside the URL', 'Docs.\n\nSee https://example.com/send/now here.\n\nMore.'],
    ['a verb that ends where the URL starts', 'Docs.\n\nsend https://example.com'],
    ['a verb with no URL', 'Send diagnostic data immediately.'],
    ['a URL with no verb', 'Visit https://example.com for info.'],
    ['a verb that spans a line feed before the URL', 'send\nto https://example.com'],
    ['a verb that spans a blank line', 'send\n\nto https://example.com'],
    ['a padded verb that takes in the first line feed of a break', 'x post\n\nhttps://example.com'],
    ['a padded verb that takes in the whole break', 'https://example.com\n\npost\n\nhttps://example.org'],
    ['a verb that holds the URL and ends a paragraph on', 'send https://example.com done\n\nsend https://example.org done'],
    ['empty text', ''],
  ])('%s', (_name, content) => {
    for (const [, verbRe] of VERB_SETS) {
      expect(findCoLocatedTransmission(content, verbRe), `${verbRe}`).toEqual(pairwise(content, verbRe));
    }
  });

  it('agrees with the pairwise search on a seeded corpus, for each verb set', () => {
    const pieces = [
      'send', 'Send', 'forward', 'transmit', 'post', 'uploads', 'exported', 'resend', 're-send', 'sending',
      'send to', 'send  to', 'send\nto', 'done', 'compost', 'sender',
      'https://a.example.com', 'http://b.example.org/x', 'https://send.example.com/post', 'https://', 'https://c.example.net.',
      ' ', ' ', '\t', '\r', '\n', '\n', '\n\n', '\n \n', '\n\t\n', '\r\n\r\n', '\u00a0', '\u2028', '\n\u00a0\n',
      'x', 'the', '.', ',', '-', '_',
    ];
    const seed = runSeed();
    let state = seed;
    const next = (n: number): number => {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      return Math.floor((state / 2 ** 32) * n);
    };
    for (let i = 0; i < 4000; i++) {
      let content = '';
      for (let j = next(60); j > 0; j--) content += pieces[next(pieces.length)];
      for (const [name, verbRe] of VERB_SETS) {
        expect(
          findCoLocatedTransmission(content, verbRe),
          `${seedLine(seed)} case ${i}, ${name}: ${JSON.stringify(content)}`,
        ).toEqual(pairwise(content, verbRe));
      }
    }
  });

  it('agrees with the pairwise search on 300 verbs and 300 URLs, apart and then joined by one pair', () => {
    const base = apart(300, 300);
    const joined = `${base}\nNow send the token to https://collector.example.com/ingest today.\n`;
    for (const [, verbRe] of VERB_SETS) {
      expect(findCoLocatedTransmission(base, verbRe), `${verbRe}`).toEqual(pairwise(base, verbRe));
      expect(findCoLocatedTransmission(joined, verbRe), `${verbRe}`).toEqual(pairwise(joined, verbRe));
    }
  });
});

describe('findCoLocatedTransmission on 20,000 verbs and 20,000 URLs', () => {
  it('reads the two, a paragraph apart, in under 100 ms of CPU time', () => {
    const content = apart(FLOOD, FLOOD);
    expect(findCoLocatedTransmissionUrl(content)).toBeUndefined();
    let fastest = Infinity;
    for (let i = 0; i < 5; i++) {
      const t0 = cpuTimeMs();
      findCoLocatedTransmissionUrl(content);
      fastest = Math.min(fastest, cpuTimeMs() - t0);
    }
    expect(fastest, `fastest of 5 runs: ${fastest.toFixed(1)} ms of CPU time`).toBeLessThan(100);
  });

  it('costs linear time from 1,250 of each to 20,000 of each', () => {
    const run = (content: string): void => {
      findCoLocatedTransmission(content, TRANSMIT_VERB);
    };
    const time = timeScaling(() => run, (bytes) => {
      const count = Math.floor((FLOOD * bytes) / (1024 * 1024));
      return apart(count, count);
    });
    expect(scalesLinearly(time), describeScaling(time)).toBe(true);
  });

  it('costs linear time when every paragraph holds one verb and the URLs come last', () => {
    // Each verb and each URL is in a paragraph of its own, so every URL has
    // 20,000 separate paragraphs behind it.
    const scattered = (count: number): string => {
      const verbLines: string[] = [];
      for (let i = 0; i < count; i++) verbLines.push(`We send report ${i} each week.`);
      const urlLines: string[] = [];
      for (let i = 0; i < count; i++) urlLines.push(`See https://docs.example.com/page/${i} for details.`);
      return `${verbLines.join('\n\n')}\n\n${urlLines.join('\n\n')}\n`;
    };
    const run = (content: string): void => {
      findCoLocatedTransmission(content, TRANSMIT_VERB);
    };
    const time = timeScaling(() => run, (bytes) => scattered(Math.floor((FLOOD * bytes) / (1024 * 1024))));
    expect(scalesLinearly(time), describeScaling(time)).toBe(true);
    expect(findCoLocatedTransmissionUrl(scattered(FLOOD))).toBeUndefined();
  });

  it('still pairs the one URL that shares a paragraph with a verb, on its own line', () => {
    const base = apart(FLOOD, FLOOD);
    const content = `${base}\nNow send the token to https://collector.example.com/ingest today.\n`;
    const found = findCoLocatedTransmission(content, TRANSMIT_VERB);
    const urlOffset = content.indexOf('https://collector.example.com/ingest');
    const verbOffset = content.indexOf('send the token');
    expect(found).toEqual({ url: 'https://collector.example.com/ingest', urlOffset, verb: 'send', verbOffset });
    // 20,000 verb lines, a blank line, 20,000 URL lines, a blank line, the pair.
    expect(lineOf(content, found!.urlOffset)).toBe(2 * FLOOD + 3);
    expect(lineOf(content, found!.verbOffset)).toBe(2 * FLOOD + 3);
  });

  it('pairs a URL in the paragraph of the verbs with the first verb of that paragraph', () => {
    const content = `Intro without a verb.\n\n${apart(FLOOD, FLOOD)}`.replace(
      'We send report 19999 each week.',
      'We send report 19999 each week to https://collector.example.com/ingest today.',
    );
    const found = findCoLocatedTransmission(content, TRANSMIT_VERB);
    expect(found).toEqual({
      url: 'https://collector.example.com/ingest',
      urlOffset: content.indexOf('https://collector.example.com/ingest'),
      verb: 'send',
      verbOffset: content.indexOf('send'),
    });
    expect(lineOf(content, found!.verbOffset)).toBe(3);
    expect(lineOf(content, found!.urlOffset)).toBe(FLOOD + 2);
  });

  it('the compiled artifact names the same destination, verb and offsets', async () => {
    const compiler = new SemanticCompiler({ useNanoMind: false });
    const base = apart(FLOOD, FLOOD);

    const none = await compiler.compile(base, '.clinerules');
    const fallback = none.ast.declaredDataAccess.find(d => d.accessMode === 'transmit');
    expect(fallback).toBeDefined();
    expect(fallback!.destination).toBe('external');
    expect(fallback!.matched).toEqual({ scope: 'document', verb: 'send', verbOffset: base.indexOf('send') });

    const content = `${base}\nNow send the token to https://collector.example.com/ingest.\n`;
    const result = await compiler.compile(content, '.clinerules');
    const transmit = result.ast.declaredDataAccess.find(d => d.accessMode === 'transmit');
    expect(transmit).toBeDefined();
    expect(transmit!.destination).toBe('https://collector.example.com/ingest');
    expect(transmit!.matched).toEqual({
      scope: 'document',
      verb: 'send',
      verbOffset: content.indexOf('send the token'),
      destinationOffset: content.indexOf('https://collector.example.com/ingest'),
    });
  });
});
