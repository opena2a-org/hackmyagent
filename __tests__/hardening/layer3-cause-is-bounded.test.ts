/**
 * #918 — the cause a `SEM-LLM-NOT-ANALYZED` record carries is bounded where
 * the record is made, and the record carries it as `guidance` too.
 *
 * The scanner wrote whatever reason or error text it was handed into the
 * record's message, at any length and with any character in it, and the text
 * report printed none of it: a card renders `guidance`, and the record had
 * none. This drives the real scanner with Layer 3 replaced, once handing back
 * a reason and once throwing, and reads both records.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { writeFile } from 'node:fs/promises';
import path from 'node:path';
import { tempDir } from '../helpers/temp-dir';
import { CAUSE_TEXT_LIMIT } from '../../src/semantic/llm/failure';

const MARKER = 'ZZ-TEXT-PAST-THE-LIMIT-918';
/** Two lines, an escape sequence and a bidi override, then far more text than a cause carries. */
const RAW = `first line\nsecond \u001b[2Jline\u202E ${'x'.repeat(CAUSE_TEXT_LIMIT)}${MARKER.repeat(200)}`;
const BOUNDED_START = 'first line second [2Jline ';
const CUT = `… (cut at ${CAUSE_TEXT_LIMIT} characters)`;

const behaviour: { mode: 'reason' | 'throw'; reason: string; analyzed: string[]; alsoUnanalyzed: string[] } = {
  mode: 'reason', reason: RAW, analyzed: [], alsoUnanalyzed: [],
};

vi.mock('../../src/semantic', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/semantic')>();
  class StubLLMAnalyzer {
    constructor(_opts: unknown) {}
    async analyze(files: { path: string }[]) {
      behaviour.analyzed.push(...files.map((f) => f.path));
      if (behaviour.mode === 'throw') throw new Error(RAW);
      return {
        findings: [],
        cost: 0,
        cachedResults: 0,
        unanalyzed: [...files.map((f) => f.path), ...behaviour.alsoUnanalyzed]
          .map((p) => ({ path: p, reason: behaviour.reason })),
      };
    }
  }
  return { ...actual, LLMAnalyzer: StubLLMAnalyzer };
});

import { HardeningScanner } from '../../src/hardening/scanner';

let dir: string;
let priorKey: string | undefined;

beforeEach(() => {
  behaviour.mode = 'reason';
  behaviour.reason = RAW;
  behaviour.analyzed.length = 0;
  behaviour.alsoUnanalyzed.length = 0;
  dir = tempDir('hma-918-bounded-');
  // Layer 3 is gated on a key being present. The analyzer above never reads it.
  priorKey = process.env.ANTHROPIC_API_KEY;
  process.env.ANTHROPIC_API_KEY = 'unused-by-the-stub';
});

afterEach(() => {
  if (priorKey === undefined) delete process.env.ANTHROPIC_API_KEY;
  else process.env.ANTHROPIC_API_KEY = priorKey;
});

async function records() {
  // `mcp.json` is the file Layer 3 is handed; a config file is never sent.
  await writeFile(path.join(dir, 'mcp.json'), JSON.stringify({ mcpServers: { docs: { command: 'node', args: ['docs.js'] } } }, null, 2));
  const result = await new HardeningScanner().scan({ targetDir: dir, deep: true });
  expect(behaviour.analyzed, 'Layer 3 was never reached, so this case measured nothing').toContain('mcp.json');
  return result.findings.filter((f) => f.checkId === 'SEM-LLM-NOT-ANALYZED');
}

/** What every record of this id owes its reader, whatever the cause text was. */
function expectBounded(text: string) {
  expect(text).toContain(BOUNDED_START);
  expect(text).toContain(CUT);
  expect(text).not.toContain(MARKER);
  expect(text).not.toMatch(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u);
  expect(text).toContain('This is a gap in coverage, not a clean result');
}

describe('#918 the cause of a SEM-LLM-NOT-ANALYZED record is bounded and reaches the text report', () => {
  it('a file with no readable answer: the reason is on one line and cut, and the record still names the file', async () => {
    const found = await records();
    expect(found).toHaveLength(1);
    const [record] = found;
    expect(record.name).toBe('Deep analysis did not complete for this file');
    expect(record.severity).toBe('medium');
    expect(record.passed).toBe(false);
    expect(record.file).toBe('mcp.json');
    expect(record.message.startsWith('mcp.json was not analyzed: first line second ')).toBe(true);
    expectBounded(record.message);
  });

  it('a file with no readable answer: a reason within the limit is carried whole', async () => {
    behaviour.reason = "the provider's rate limit was reached (HTTP 429)";
    const [record] = await records();
    expect(record.message).toBe(
      "mcp.json was not analyzed: the provider's rate limit was reached (HTTP 429). "
      + 'This is a gap in coverage, not a clean result — the checks that did run are unaffected.',
    );
  });

  it('Layer 3 throws: the error text is on one line and cut, and the record is still filed once for the run', async () => {
    behaviour.mode = 'throw';
    const found = await records();
    expect(found).toHaveLength(1);
    const [record] = found;
    expect(record.name).toBe('Deep analysis did not run');
    expect(record.severity).toBe('medium');
    expect(record.passed).toBe(false);
    expect(record.file).toBe('.');
    expect(record.message.startsWith('Deep analysis did not run: the Layer 3 call failed (first line second ')).toBe(true);
    expect(record.message).toMatch(/\d+ files? it would have analyzed (was|were) not analyzed/);
    expectBounded(record.message);
  });

  it('both records carry the cause as guidance, which is what a text card prints', async () => {
    const [perFile] = await records();
    expect(perFile.guidance).toBe(perFile.message.replace(/^mcp\.json was /, 'This file was '));
    expectBounded(perFile.guidance!);
    behaviour.mode = 'throw';
    behaviour.analyzed.length = 0;
    const [forRun] = await records();
    expect(forRun.guidance).toBe(forRun.message);
  });

  it('the guidance is one line whatever the file is called, so a card prints the cause', async () => {
    // A card prints the first line of a record's guidance. The file's name is
    // on the card's own line, and is not in the sentence that holds the cause.
    behaviour.reason = "the provider's rate limit was reached (HTTP 429)";
    behaviour.alsoUnanalyzed.push('notes\n/second-line.md');
    const found = await records();
    expect(found).toHaveLength(2);
    for (const record of found) {
      expect(record.guidance).toBe(
        "This file was not analyzed: the provider's rate limit was reached (HTTP 429). "
        + 'This is a gap in coverage, not a clean result — the checks that did run are unaffected.',
      );
    }
    expect(found.map((r) => r.file).sort()).toEqual(['mcp.json', 'notes\n/second-line.md']);
  });
});
