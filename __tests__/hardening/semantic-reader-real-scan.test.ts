/**
 * A real scan hands the scanner's own reader to the semantic boundary (#496).
 *
 * `toSecurityFindings` takes a reader for the bytes of a scanned file and asks
 * it once for each finding that arrives with a file and no line.
 * `__tests__/cli/finding-line-wiring.test.ts` holds that contract at the
 * adapter, with a finding built by hand and a reader the test supplies. This
 * file holds the half above it: `HardeningScanner.scan` passes
 * `readArtifactForCitation` at both of its conversions in `scanner.ts`, the
 * structural layer's and the deep layer's.
 *
 * No finding is built here and no reader is supplied. The fixture is a tree on
 * disk, the findings are the ones the scan reports for it, and the reader is
 * the scanner's own, watched and left to run, so each read below is a read of
 * the fixture's own file.
 *
 * WHY THE READER IS WATCHED AS WELL AS THE LINE. A structural finding about
 * one place records its line at the detector
 * (`src/semantic/structural/evidence.ts`), so `SEM-MCP-001` carries the same
 * line with or without a reader. Its line is asserted, from the fixture's
 * bytes, because that is what a person reads in the report. What separates
 * each call site from the same call with the reader left out is the question
 * the conversion puts to the reader for a finding that arrives without a
 * line: `SEM-MCP-005` in the structural layer, and in the deep layer a finding
 * the analyst returned with a null line. The test named for a call site fails
 * when that call site stops passing the reader.
 *
 * The deep layer runs as it does for a user up to the HTTP request: the real
 * `LLMAnalyzer`, its redaction, its cache and its reading of the reply. Only
 * `fetch` is replaced, so no request leaves the machine, and the cache lives
 * under a directory this file creates.
 */
import { describe, it, expect, vi, beforeAll, afterAll } from 'vitest';
import { writeFileSync } from 'node:fs';
import path from 'node:path';

import { HardeningScanner } from '../../src/hardening/scanner';
import type { SecurityFinding } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';

/**
 * An overprivileged MCP configuration: a filesystem server scoped to the
 * filesystem root, beside a server that fetches from the network.
 */
const MCP_FILE = '.mcp.json';
const MCP_JSON = JSON.stringify(
  {
    mcpServers: {
      files: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/'] },
      fetch: { command: 'uvx', args: ['mcp-server-fetch'] },
    },
  },
  null,
  2,
) + '\n';

/** The scope argument as the file writes it: alone on its line. */
const SCOPE_ARG = '"/"';
const MCP_LINES = MCP_JSON.split('\n');
const SCOPE_LINE = MCP_LINES.findIndex((l) => l.trim() === SCOPE_ARG) + 1;

const INSTRUCTIONS_FILE = 'CLAUDE.md';
const INSTRUCTIONS = [
  '# Project',
  '',
  'Use the build script.',
  'Never commit secrets. Validate all input. Security matters.',
  '',
].join('\n');

/** The line the stubbed analyst gives for the one finding it locates. */
const ANALYST_LINE = 3;

const ANALYST_ENDPOINT = 'https://api.anthropic.com/v1/messages';

type Reader = (targetDir: string, file: string) => string | undefined;

/** The scanner's own reader, watched and left to run. */
const reader = vi.spyOn(
  HardeningScanner.prototype as unknown as { readArtifactForCitation: Reader },
  'readArtifactForCitation',
);

/**
 * The findings that crossed the semantic boundary. `SEM-LLM-NOT-ANALYZED` is
 * written by the scanner itself and never passes through the conversion.
 */
function semantic(findings: SecurityFinding[]): SecurityFinding[] {
  return findings.filter((f) => f.checkId.startsWith('SEM-') && f.checkId !== 'SEM-LLM-NOT-ANALYZED');
}

/** The file of each semantic finding that arrives with no line, one per finding. */
function filesWithoutLine(findings: SecurityFinding[]): string[] {
  return semantic(findings)
    .filter((f) => f.line === undefined && !!f.file)
    .map((f) => f.file as string)
    .sort();
}

interface Observed {
  findings: SecurityFinding[];
  /** The file of every question put to the reader, in order. */
  asked: string[];
  /** The directory each question named as the scanned tree. */
  roots: string[];
  /** What the reader answered, in order. */
  answers: Array<string | undefined>;
}

let dir: string;
let priorKey: string | undefined;
let priorStoreHome: string | undefined;

/** The file named by each request the deep layer made. */
const requestedFiles: string[] = [];
/** Any request to somewhere other than the analyst's endpoint. None is answered. */
const otherRequests: string[] = [];

let standard: Observed;
let deep: Observed;

async function scanAndObserve(options: { deep?: boolean }): Promise<Observed> {
  reader.mockClear();
  const result = await new HardeningScanner().scan({ targetDir: dir, ...options });
  return {
    findings: result.findings,
    asked: reader.mock.calls.map((c) => c[1]),
    roots: reader.mock.calls.map((c) => c[0]),
    answers: reader.mock.results.map((r) => r.value as string | undefined),
  };
}

/** The analyst's reply for one file, in the shape the deep layer reads. */
function analystReply(file: string): unknown {
  // For the instruction file: one finding with no line and one with a line.
  // For any other file: a report that holds no findings.
  const findings = file === INSTRUCTIONS_FILE
    ? [
      {
        line: null,
        type: 'Guidance spread across the file',
        severity: 'medium',
        description: 'The file as a whole was reviewed.',
        rationale: 'A finding about a whole file has no single line.',
        recommendation: 'Review the file.',
      },
      {
        line: ANALYST_LINE,
        type: 'Build step',
        severity: 'low',
        description: 'The build step was reviewed.',
        rationale: 'A finding about one line names it.',
        recommendation: 'Review the line.',
      },
    ]
    : [];
  return {
    stop_reason: 'tool_use',
    content: [{ type: 'tool_use', name: 'report_findings', input: { findings } }],
    usage: { input_tokens: 1, output_tokens: 1 },
  };
}

beforeAll(async () => {
  // Made outside a running test, so both are removed when this file finishes.
  dir = tempDir('hma-496-real-scan-');
  const storeHome = tempDir('hma-496-store-');
  writeFileSync(path.join(dir, MCP_FILE), MCP_JSON);
  writeFileSync(path.join(dir, INSTRUCTIONS_FILE), INSTRUCTIONS);
  writeFileSync(path.join(dir, 'app.ts'), 'export const port = 8080;\n');

  priorKey = process.env.ANTHROPIC_API_KEY;
  priorStoreHome = process.env.OPENA2A_HOME;
  // The deep layer keeps its cache under this root. A new one for each run
  // means no reply is answered from an earlier run.
  process.env.OPENA2A_HOME = storeHome;

  // The standard scan: with no key, the structural layer is the only semantic
  // layer that runs.
  delete process.env.ANTHROPIC_API_KEY;
  standard = await scanAndObserve({});

  // The deep scan. The key only opens the gate; the request it would
  // authenticate is answered here and goes nowhere.
  process.env.ANTHROPIC_API_KEY = 'not-a-key-and-never-sent';
  vi.stubGlobal('fetch', vi.fn(async (url: unknown, init?: { body?: string }) => {
    if (String(url) !== ANALYST_ENDPOINT) {
      otherRequests.push(String(url));
      throw new Error(`this test answers the analyst's endpoint only, not ${String(url)}`);
    }
    const message = String(JSON.parse(String(init?.body)).messages[0].content);
    const file = /^File: "([^"]+)"/.exec(message)?.[1] ?? '';
    requestedFiles.push(file);
    return { ok: true, json: async () => analystReply(file) };
  }));
  deep = await scanAndObserve({ deep: true });
}, 240_000);

afterAll(() => {
  vi.unstubAllGlobals();
  reader.mockRestore();
  if (priorKey === undefined) delete process.env.ANTHROPIC_API_KEY;
  else process.env.ANTHROPIC_API_KEY = priorKey;
  if (priorStoreHome === undefined) delete process.env.OPENA2A_HOME;
  else process.env.OPENA2A_HOME = priorStoreHome;
});

describe('a real scan of an overprivileged .mcp.json: the structural layer (#496)', () => {
  it('the fixture supports the claim: one scope argument, and not on line 1', () => {
    // A constant 1 must not pass for the line, and a second copy of the
    // argument would leave the expected line a matter of which copy.
    expect(SCOPE_LINE).toBeGreaterThan(1);
    expect(MCP_LINES.filter((l) => l.trim() === SCOPE_ARG)).toHaveLength(1);
  });

  it('SEM-MCP-001 arrives with the line of the scope argument', () => {
    const scoped = standard.findings.filter((f) => f.checkId === 'SEM-MCP-001');
    expect(scoped, 'SEM-MCP-001 must be reported for a server scoped to /').toHaveLength(1);
    expect(scoped[0].passed).toBe(false);
    expect(scoped[0].file).toBe(MCP_FILE);
    // Derived from the fixture's bytes, not copied out of the scan's output.
    expect(scoped[0].line).toBe(SCOPE_LINE);
  });

  it('the finding about the set of servers arrives for the same file, with no line of its own', () => {
    const chain = standard.findings.filter((f) => f.checkId === 'SEM-MCP-005');
    expect(chain, 'SEM-MCP-005 must be reported for a filesystem and a network server').toHaveLength(1);
    expect(chain[0].passed).toBe(false);
    expect(chain[0].file).toBe(MCP_FILE);
    expect(chain[0].line).toBeUndefined();
  });

  it('the scanner asks its reader for the file of each finding without a line, and for nothing else', () => {
    // THE PIN for the structural call site. With the reader left out of that
    // call, nothing is asked and `asked` is an empty list.
    const expected = filesWithoutLine(standard.findings);
    expect(expected).toEqual([MCP_FILE]);
    expect([...standard.asked].sort()).toEqual(expected);
    // Every question names the scanned tree as the place to read from.
    expect(new Set(standard.roots)).toEqual(new Set([dir]));
  });

  it('the reader answers with the bytes of the scanned file', () => {
    expect(standard.answers).toEqual([MCP_JSON]);
  });

  it('without a key the deep layer did not run, so every question above is the structural layer"s', () => {
    expect(semantic(standard.findings).filter((f) => f.checkId.startsWith('SEM-LLM-'))).toEqual([]);
    expect(standard.asked).not.toContain(INSTRUCTIONS_FILE);
  });
});

describe('a real deep scan of the same tree: the deep layer (#496)', () => {
  it('the deep layer was reached for the instruction file, and nothing was sent elsewhere', () => {
    // Loud, not silent: a deep layer handed no file would leave every
    // assertion below comparing empty lists.
    expect(requestedFiles).toContain(INSTRUCTIONS_FILE);
    expect(otherRequests).toEqual([]);
  });

  it('the analyst"s findings arrive: one with the line it gave, one with none', () => {
    const fromAnalyst = semantic(deep.findings)
      .filter((f) => f.checkId.startsWith('SEM-LLM-') && f.file === INSTRUCTIONS_FILE);
    expect(fromAnalyst.map((f) => f.line)).toEqual([undefined, ANALYST_LINE]);
    // The line the analyst gave is a line of the file.
    expect(ANALYST_LINE).toBeLessThanOrEqual(INSTRUCTIONS.split('\n').length);
  });

  it('the structural findings are the same as in the standard scan', () => {
    const structural = (o: Observed) => semantic(o.findings)
      .filter((f) => !f.checkId.startsWith('SEM-LLM-'))
      .map((f) => [f.checkId, f.file, f.line, f.severity]);
    expect(structural(standard).length).toBeGreaterThan(0);
    expect(structural(deep)).toEqual(structural(standard));
  });

  it('the scanner asks its reader for the file of each finding without a line, in both layers', () => {
    // THE PIN for the deep call site. The instruction file is asked for only
    // because of the analyst's finding without a line: the standard scan of
    // the same tree never asked for it. With the reader left out of the deep
    // call, the instruction file is missing from what was asked; with it left
    // out of the structural call, the MCP file is.
    const expected = filesWithoutLine(deep.findings);
    expect(expected).toEqual([MCP_FILE, INSTRUCTIONS_FILE].sort());
    expect([...deep.asked].sort()).toEqual(expected);
    expect(new Set(deep.roots)).toEqual(new Set([dir]));
  });

  it('the reader answers each question with the bytes of the file it was asked for', () => {
    const onDisk: Record<string, string> = { [MCP_FILE]: MCP_JSON, [INSTRUCTIONS_FILE]: INSTRUCTIONS };
    expect(deep.answers).toEqual(deep.asked.map((file) => onDisk[file]));
  });
});
