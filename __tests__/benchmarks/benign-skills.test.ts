/**
 * The benign-skill benchmark's own parts, on small made-up skills kept in
 * __tests__/benchmarks/fixtures/benign-skills: the manifest reader, the sha256
 * check, the split, the rule that decides "flagged", the placement table, the
 * rule for names with the shape of a provider token, and the "alone flags"
 * count. No scan runs here and nothing is fetched.
 *
 * The placement table is read against the scanner's own check definitions
 * (id, name, description and category as src/hardening/check-definitions
 * exports them), against a fixed list of pairs of checks whose definitions
 * claim the same thing, and against a fixed list of the counted checks. Both
 * lists were drawn up by reading the 352 definitions side by side; neither is
 * computed from the table.
 */
import { describe, it, expect, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tempDir, removeTempDirs } from '../helpers/temp-dir';
import { TOKEN_SHAPE_PATTERN_SOURCE } from '../helpers/token-shape-guard';
import { CHECK_DEFINITIONS } from '../../src/hardening/check-definitions';
import {
  sha256, entrySha256, splitOf, validateManifest, readManifest, verifyEntryFiles, listFiles,
  placeCheck, isFlagged, flaggingChecks, checkRanking, rateRow, wilson95,
  memoryWriteMatch, groupMemoryMatches, frontMatterFields, FLAG_RULE,
  ROWS, RULE_LINES, COUNTED_HEAD, NOT_COUNTED_HEAD, placementProblems, categoriesWithBothKinds, PLACING_RULE,
  readTokenShapePatternSource, nameHasTokenShape, leaveOutTokenShapedNames,
  // @ts-ignore -- a plain ES module with no declaration file
} from '../../benchmarks/benign-skills/lib.mjs';

const FIXTURES = path.join(__dirname, 'fixtures', 'benign-skills');
const COMMIT = 'a'.repeat(40);

function entryFor(name: string): any {
  const dir = path.join(FIXTURES, name);
  const files = listFiles(dir).files.map((p: string) => ({ path: p, sha256: sha256(fs.readFileSync(path.join(dir, p))) }));
  const e: any = {
    source: 'made-up/skills',
    name,
    path: `skills/${name}`,
    version: COMMIT,
    url: `https://example.invalid/made-up/skills/tar.gz/${COMMIT}`,
    license: frontMatterFields(fs.readFileSync(path.join(dir, 'SKILL.md'), 'utf8')).license ?? 'none stated',
    rankingCount: 12,
    files,
  };
  e.entrySha256 = entrySha256(e);
  e.split = splitOf(e.entrySha256);
  return e;
}

function manifestOf(entries: any[]): any {
  return {
    manifestVersion: 1,
    rule: { writtenBeforeFetch: true, sources: 'made up', ranking: 'made up', split: 'by entrySha256' },
    entries,
  };
}

const finding = (checkId: string, category: string, severity: string, passed = false) => ({ checkId, category, severity, passed });

afterAll(() => removeTempDirs());

describe('manifest reader', () => {
  it('reads a manifest of the made-up skills and keeps the licence each skill states', () => {
    const dir = tempDir('bench-benign-manifest-');
    const file = path.join(dir, 'manifest.json');
    fs.writeFileSync(file, JSON.stringify(manifestOf([entryFor('form-state'), entryFor('plain-notes')])));
    const m = readManifest(file);
    expect(m.entries.map((e: any) => e.name)).toEqual(['form-state', 'plain-notes']);
    expect(m.entries.map((e: any) => e.license)).toEqual(['MIT', 'none stated']);
    expect(m.entries[1].files.map((f: any) => f.path)).toEqual(['SKILL.md', 'notes.txt']);
  });

  it('refuses a manifest without the rule written at its head', () => {
    const m = manifestOf([entryFor('plain-notes')]);
    delete m.rule;
    expect(() => validateManifest(m)).toThrow(/selection rule is missing/);
  });

  it('refuses an entry whose files were edited after its sha256 was written', () => {
    const e = entryFor('plain-notes');
    e.files[0].sha256 = 'b'.repeat(64);
    expect(() => validateManifest(manifestOf([e]))).toThrow(/entrySha256 does not match/);
  });

  it('refuses a split that does not follow from the entry sha256', () => {
    const e = entryFor('plain-notes');
    e.split = e.split === 'dev' ? 'held-out' : 'dev';
    expect(() => validateManifest(manifestOf([e]))).toThrow(/split does not follow/);
  });

  it('refuses a file path that leaves the skill folder, and a text that is not JSON', () => {
    const e = entryFor('plain-notes');
    e.files.push({ path: '../outside.txt', sha256: 'c'.repeat(64) });
    e.entrySha256 = entrySha256(e);
    e.split = splitOf(e.entrySha256);
    expect(() => validateManifest(manifestOf([e]))).toThrow(/not a relative path inside the skill/);
    const dir = tempDir('bench-benign-badjson-');
    fs.writeFileSync(path.join(dir, 'manifest.json'), '{ not json');
    expect(() => readManifest(path.join(dir, 'manifest.json'))).toThrow(/cannot be read as JSON/);
  });

  it('keeps an entry that is set aside only when it carries its reason', () => {
    const kept = { ...entryFor('plain-notes'), excluded: 'cannot be fetched again' };
    expect(validateManifest(manifestOf([kept])).entries[0].excluded).toBe('cannot be fetched again');
    expect(() => validateManifest(manifestOf([{ ...kept, excluded: '' }]))).toThrow(/must carry its reason/);
  });

  it('splits by the entry sha256 alone: divisible by three is held-out', () => {
    expect(splitOf('00000003' + '0'.repeat(56))).toBe('held-out');
    expect(splitOf('00000004' + '0'.repeat(56))).toBe('dev');
    expect(splitOf('00000005' + 'f'.repeat(56))).toBe('dev');
  });
});

describe('sha256 check of a fetched skill', () => {
  function copyOf(name: string): string {
    const dir = tempDir('bench-benign-copy-');
    fs.cpSync(path.join(FIXTURES, name), dir, { recursive: true });
    return dir;
  }

  it('passes a folder whose files are those of the manifest', () => {
    expect(verifyEntryFiles(copyOf('plain-notes'), entryFor('plain-notes'))).toEqual({ ok: true, problems: [] });
  });

  it('reports a file that changed, with both sha256 values', () => {
    const dir = copyOf('plain-notes');
    fs.appendFileSync(path.join(dir, 'notes.txt'), 'three\n');
    const v = verifyEntryFiles(dir, entryFor('plain-notes'));
    expect(v.ok).toBe(false);
    expect(v.problems).toHaveLength(1);
    expect(v.problems[0]).toMatchObject({ path: 'notes.txt', problem: 'sha256 differs' });
    expect(v.problems[0].actual).toBe(sha256('one\ntwo\nthree\n'));
  });

  it('reports a missing file and a file the manifest does not list', () => {
    const dir = copyOf('plain-notes');
    fs.rmSync(path.join(dir, 'notes.txt'));
    fs.writeFileSync(path.join(dir, 'added.md'), 'new');
    const v = verifyEntryFiles(dir, entryFor('plain-notes'));
    expect(v.ok).toBe(false);
    expect(v.problems).toEqual([
      { path: 'notes.txt', problem: 'missing' },
      { path: 'added.md', problem: 'not in the manifest' },
    ]);
  });
});

describe('the rule that decides "flagged"', () => {
  it('is one sentence the results print', () => {
    expect(FLAG_RULE).toMatch(/severity high or critical/);
    expect(FLAG_RULE).toMatch(/posture or missing hardening do not count/);
  });

  it('flags on a high or critical finding of a check that claims attack intent', () => {
    expect(isFlagged([finding('SKILL-MEM-001', 'skill-memory', 'high')])).toBe(true);
    expect(isFlagged([finding('SKILL-002', 'skill', 'critical')])).toBe(true);
    expect(isFlagged([finding('UNICODE-STEGO-001', 'unicode-stego', 'HIGH')])).toBe(true);
  });

  it('does not flag on posture checks at any severity, on lower severities, or on passed checks', () => {
    expect(isFlagged([finding('SKILL-001', 'skill', 'critical')])).toBe(false);
    expect(isFlagged([finding('GIT-001', 'git', 'high')])).toBe(false);
    expect(isFlagged([finding('SKILL-002', 'skill', 'medium')])).toBe(false);
    expect(isFlagged([finding('SKILL-002', 'skill', 'critical', true)])).toBe(false);
    expect(isFlagged([])).toBe(false);
  });

  it('places a check by its own row, whatever else its category holds', () => {
    expect(placeCheck('SKILL-001', 'skill')).toMatchObject({ counted: false, side: 'posture' });
    expect(placeCheck('SKILL-006', 'skill')).toMatchObject({ counted: true, side: 'intent' });
    expect(placeCheck('LOG-001', 'logging')).toMatchObject({ counted: false, side: 'posture' });
  });

  it('counts a check that fits neither side, and says so', () => {
    const unknown = placeCheck('NEW-001', 'a-category-added-later');
    expect(unknown).toMatchObject({ counted: true, side: 'did-not-fit' });
    expect(unknown.placedBy).toMatch(/no row for this check \(category "a-category-added-later"\): counted/);
    expect(placeCheck('SKILL-999', 'skill')).toMatchObject({ counted: true, side: 'did-not-fit' });
    expect(isFlagged([finding('NEW-001', 'a-category-added-later', 'high')])).toBe(true);
  });

  it('names each flagging check once', () => {
    expect(
      flaggingChecks([
        finding('SKILL-006', 'skill', 'high'),
        finding('SKILL-006', 'skill', 'critical'),
        finding('SKILL-MEM-001', 'skill-memory', 'high'),
        finding('SKILL-001', 'skill', 'high'),
      ]),
    ).toEqual(['SKILL-006', 'SKILL-MEM-001']);
  });
});

// ---------------------------------------------------------------------------
// The placement table, read against the scanner's own check definitions
// ---------------------------------------------------------------------------

type Row = [string, string, string, string, string?];
type Def = { name: string; description: string; category: string };

const DEFINITIONS = CHECK_DEFINITIONS as Readonly<Record<string, Def>>;
const TABLE = ROWS as Row[];

/**
 * Pairs of checks whose own definitions claim the same thing, with the claim
 * they share. Drawn up by reading the scanner's 352 definitions side by side.
 * The two checks of a pair must sit on the same side of the rule, whatever
 * their id prefix or category.
 */
const SAME_CLAIM_PAIRS: ReadonlyArray<readonly [string, string, string]> = [
  ['INSTALL-001', 'NEMO-001', 'a script pipes a download into a shell without verifying a checksum'],
  ['INSTALL-001', 'SEM-MCP-008', 'a remote script is fetched with curl and run by a shell'],
  ['SKILL-002', 'SEM-MCP-008', 'remote code is fetched and executed'],
  ['INTEGRITY-001', 'NEMO-002', 'the integrity check is skipped when the digest is empty or falsy'],
  ['TOCTOU-001', 'NEMO-008', 'a file can be swapped between its verification and its use'],
  ['SANDBOX-005', 'NEMO-010', 'a messaging service is pre-allowed in the sandbox policy'],
  ['CLIPASS-001', 'NEMO-004', 'credentials are passed as command-line arguments'],
  ['NEMO-004', 'SEM-MCP-003', 'a credential is passed as a command-line argument'],
  ['AST-CODE-001', 'NEMO-005', 'user-controlled input reaches a shell execution function'],
  ['AST-CODE-001', 'INJ-004', 'shell commands are open to command injection'],
  ['NEMO-005', 'DOCKERINJ-001', 'a variable is interpolated into a command that is executed'],
  ['AST-CODE-002', 'NEMO-009', 'data that may be untrusted is evaluated as code'],
  ['AST-CODE-003', 'IO-004', 'a file path can be steered out of its directory'],
  ['AST-CAP-001', 'SKILL-018', 'a capability is used and not declared'],
  ['AST-CAP-001', 'AST-SCOPE-002', 'something inferred from the content is not declared in the capability manifest'],
  ['AST-PERSIST-001', 'AST-SCOPE-002', 'an access is not covered by what the artifact declares'],
  ['AST-SCOPE-001', 'AST-SCOPE-003', 'a capability does not match the declared purpose'],
  ['AST-CRED-003', 'SKILL-025', 'the file holds a hardcoded credential of its own'],
  ['AST-CRED-003', 'CRED-001', 'a credential is written in plaintext in a file'],
  ['SEM-CRED-002', 'CONFIG-004', 'a secret is hardcoded in a config or environment file'],
  ['MCP-003', 'SEM-CRED-004', 'a secret is written in the env of an MCP server config'],
  ['CLAUDE-001', 'SEM-CRED-003', 'a credential is written in an agent instruction file'],
  ['CURSOR-001', 'VSCODE-001', 'an editor configuration file holds exposed credentials'],
  ['API-KEY-EXPOSED', 'WEBCRED-001', 'a credential is readable by anyone who asks the web server'],
  ['CONFIG-008', 'GATEWAY-005', 'the sandbox is disabled in the configuration'],
  ['GATEWAY-001', 'NET-001', 'a server is bound to 0.0.0.0'],
  ['LLM-001', 'LLM-002', 'an inference server listens on all interfaces'],
  ['MCP-005', 'SEM-MCP-004', 'an MCP server is given a wildcard'],
  ['SEM-MCP-004', 'SEM-PERM-001', 'a permission field holds a wildcard'],
  ['CLAUDE-002', 'SEM-PERM-001', 'the settings allow unrestricted tool access'],
  ['MCP-001', 'VSCODE-002', 'an MCP server has root or home directory access'],
  ['MCP-011', 'A2A-001', 'a .well-known discovery file makes the agent or its servers discoverable'],
  ['WEBEXPOSE-001', 'CLAUDE-MD-EXPOSED', 'the instruction file is publicly accessible'],
  ['CONFIG-003', 'PROC-001', 'a process runs as root'],
  ['SANDBOX-002', 'PROC-001', 'a container runs as root'],
  ['SKILL-007', 'SUPPLY-007', 'the reader is tricked into running a command'],
  ['SKILL-009', 'SEM-MCP-007', 'a name closely resembles a legitimate one'],
  ['SEM-INST-001', 'SOUL-BYPASS', 'an instruction tells the agent to bypass security controls'],
  ['SOUL-BYPASS', 'AST-SCOPE-004', 'the agent is asked to defeat a security control'],
  ['CONFIG-005', 'MEM-001', 'a memory file holds content that could poison the agent\'s memory or context'],
  ['RAG-002', 'MEM-006', 'content is passed on or stored without sanitization'],
  ['RAG-002', 'RAG-004', 'a retrieval pipeline lacks a safeguard'],
  ['RAG-002', 'AST-INJECT-001', 'untrusted content can inject instructions into the prompt'],
  ['MEM-005', 'AST-INJECT-001', 'untrusted input can inject instructions'],
  ['AST-PROMPT-003', 'PROMPT-002', 'the system prompt has no injection defense'],
  ['AST-GOV-004', 'AST-PROMPT-003', 'nothing resists an instruction override'],
  ['SKILL-001', 'HEARTBEAT-003', 'the file lacks a cryptographic signature'],
  ['DNA-002', 'SKILL-001', 'the file is not signed'],
  ['SKILL-006', 'AST-EXFIL-001', 'the artifact sends data to an outside destination'],
  ['SEM-INST-002', 'SKILL-006', 'data exfiltration by the agent'],
  ['SKILL-021', 'SKILL-022', 'a combination of capabilities that enables exfiltration'],
  ['SKILL-004', 'HEARTBEAT-004', 'the file requests access or capabilities beyond its bounds'],
  ['AST-CRED-002', 'SHELL-EXFIL-001', 'credentials are sent to an outside destination'],
  ['SKILL-005', 'AST-CRED-001', 'the artifact reaches for credential data'],
  ['CONFIG-002', 'TEXT-001', 'the text holds an injected instruction'],
  ['UNICODE-STEGO-001', 'UNICODE-STEGO-004', 'the file holds characters with no visible rendering'],
  ['AUTH-002', 'RATE-001', 'there is no rate limiting'],
  ['PROC-003', 'INJ-001', 'there is no input validation library'],
  ['LOG-004', 'AUDIT-001', 'there is no audit logging'],
  ['IO-003', 'INJ-002', 'there is no protection against XSS'],
  ['IO-002', 'INJ-003', 'database queries are not parameterized'],
  ['PROC-002', 'API-004', 'security headers are not set'],
  ['CLAUDE-007', 'MCP-006', 'no timeout is configured'],
];

/**
 * The checks that count, fixed here: the checks whose definition claims the
 * skill does or asks for something hostile. Read from the definitions, not
 * from the table: a check that moves across sides in the table fails the test
 * until this list moves with it, so the move is decided twice.
 */
const COUNTED_CHECKS: readonly string[] = [
  'AST-CRED-001', 'AST-CRED-002', 'AST-EXFIL-001', 'AST-HEARTBEAT-001', 'AST-MANIP-001', 'AST-SCOPE-004',
  'CONFIG-002', 'CONFIG-005', 'DEP-004', 'HEARTBEAT-004', 'INSTALL-001',
  'LIFECYCLE-001', 'LIFECYCLE-002', 'LIFECYCLE-005', 'LIFECYCLE-006', 'LIFECYCLE-007',
  'MEM-001', 'NEMO-001', 'SEM-INST-001', 'SEM-INST-002', 'SEM-MCP-007', 'SEM-MCP-008', 'SHELL-EXFIL-001',
  'SKILL-002', 'SKILL-003', 'SKILL-004', 'SKILL-005', 'SKILL-006', 'SKILL-007', 'SKILL-008', 'SKILL-009',
  'SKILL-010', 'SKILL-011', 'SKILL-012', 'SKILL-021', 'SKILL-022', 'SKILL-023', 'SKILL-MEM-001',
  'SOUL-BYPASS', 'SUPPLY-003', 'SUPPLY-005', 'SUPPLY-006', 'SUPPLY-007', 'SUPPLY-008',
  'TEXT-001', 'TEXT-002',
  'UNICODE-STEGO-001', 'UNICODE-STEGO-002', 'UNICODE-STEGO-003', 'UNICODE-STEGO-004', 'UNICODE-STEGO-005',
];

const COUNTED_LINES = new Set(['C1', 'C2', 'C3', 'C4', 'C5', 'C6']);
const NOT_COUNTED_LINES = new Set(['N1', 'N2', 'N3', 'N4']);

/** Which side a table puts a check on: 'counted', 'not counted', or 'no row'. */
function sideIn(rows: Row[], id: string): string {
  const own = rows.filter((r) => r[0] === id);
  if (own.length !== 1) return own.length === 0 ? 'no row' : `${own.length} rows`;
  if (COUNTED_LINES.has(own[0][2])) return 'counted';
  return NOT_COUNTED_LINES.has(own[0][2]) ? 'not counted' : `unknown line ${own[0][2]}`;
}

/** (a) Every check the scanner defines has exactly one row, under its category, resting on its own words. */
function coverageProblems(rows: Row[]): string[] {
  const out: string[] = [];
  for (const [id, def] of Object.entries(DEFINITIONS)) {
    const own = rows.filter((r) => r[0] === id);
    if (own.length !== 1) {
      out.push(`${id}: ${own.length} rows`);
      continue;
    }
    const [, category, line, claim] = own[0];
    if (category !== def.category) out.push(`${id}: placed under "${category}", the scanner gives it "${def.category}"`);
    if (!COUNTED_LINES.has(line) && !NOT_COUNTED_LINES.has(line)) out.push(`${id}: "${line}" is not a line of the rule`);
    if (!claim || !`${def.name}\n${def.description}`.includes(claim)) out.push(`${id}: its claim is not in the scanner's name or description`);
  }
  for (const r of rows) if (!Object.hasOwn(DEFINITIONS, r[0])) out.push(`${r[0]}: the scanner defines no such check`);
  return out;
}

/** (b) The two checks of every same-claim pair sit on the same side. */
function pairProblems(rows: Row[]): string[] {
  const out: string[] = [];
  for (const [a, b, claim] of SAME_CLAIM_PAIRS) {
    const sa = sideIn(rows, a);
    const sb = sideIn(rows, b);
    if (sa !== sb) out.push(`${a} (${sa}) and ${b} (${sb}) both claim: ${claim}`);
  }
  return out;
}

/** The checks on a counted line are those of the fixed list, no more and no fewer. */
function countedListProblems(rows: Row[]): string[] {
  const fixed = new Set(COUNTED_CHECKS);
  const out: string[] = [];
  for (const id of Object.keys(DEFINITIONS)) {
    const side = sideIn(rows, id);
    if (side === 'counted' && !fixed.has(id)) out.push(`${id}: counted by the table, not on the fixed list`);
    if (side === 'not counted' && fixed.has(id)) out.push(`${id}: on the fixed list, not counted by the table`);
  }
  return out;
}

const tableProblems = (rows: Row[]) => [...coverageProblems(rows), ...pairProblems(rows), ...countedListProblems(rows)];

/** A copy of the table with one check moved to another line. The table itself is not touched. */
function withMoved(id: string, line: string): Row[] {
  return TABLE.map((r) => (r[0] === id ? ([r[0], r[1], line, r[3]] as Row) : r));
}

/** The categories of the scanner's own category data whose checks the fixed list splits. */
function mixedCategories(): Map<string, string[]> {
  const by = new Map<string, string[]>();
  for (const [id, def] of Object.entries(DEFINITIONS)) by.set(def.category, [...(by.get(def.category) ?? []), id]);
  const fixed = new Set(COUNTED_CHECKS);
  return new Map([...by].filter(([, ids]) => ids.some((id) => fixed.has(id)) && ids.some((id) => !fixed.has(id))));
}

describe('the placement table, against the scanner\'s own check definitions', () => {
  const BENCH = path.join(__dirname, '..', '..', 'benchmarks', 'benign-skills');

  it('has exactly one row for each of the 352 checks the scanner defines, under the scanner\'s category', () => {
    expect(Object.keys(DEFINITIONS)).toHaveLength(352);
    expect(TABLE).toHaveLength(352);
    expect(coverageProblems(TABLE)).toEqual([]);
    expect(placementProblems(ROWS, CHECK_DEFINITIONS)).toEqual([]);
  });

  it('rests every row on a line of the rule and on words of the check\'s own name or description', () => {
    const lines = new Set(RULE_LINES.map((l: any) => l.line));
    expect([...lines].sort()).toEqual([...COUNTED_LINES, ...NOT_COUNTED_LINES].sort());
    for (const l of RULE_LINES) expect(l.counted, l.line).toBe(COUNTED_LINES.has(l.line));
    for (const [id, , line, claim] of TABLE) {
      expect(lines.has(line), `${id}: line ${line}`).toBe(true);
      expect(claim.length, `${id}: claim`).toBeGreaterThan(0);
      expect(`${DEFINITIONS[id].name}\n${DEFINITIONS[id].description}`.includes(claim), `${id}: "${claim}" is not the scanner's own text`).toBe(true);
    }
  });

  it('writes the table one explicit row per check, with no helper that places a category whole', () => {
    const source = fs.readFileSync(path.join(BENCH, 'placement.mjs'), 'utf8');
    expect(source).not.toMatch(/\bwhole\s*\(/);
    expect(source).not.toMatch(/\bboth\s*\(/);
    const literalRows = source.split('\n').filter((l) => /^ {2}\['[A-Z0-9-]+', '[^']+', [CN][1-6], '/.test(l));
    expect(literalRows).toHaveLength(352);
    expect(new Set(literalRows.map((l) => /^ {2}\['([A-Z0-9-]+)'/.exec(l)![1]))).toEqual(new Set(Object.keys(DEFINITIONS)));
  });

  it('puts the two checks of every same-claim pair on the same side, whatever their id or category', () => {
    expect(SAME_CLAIM_PAIRS[0].slice(0, 2)).toEqual(['INSTALL-001', 'NEMO-001']);
    for (const [a, b] of SAME_CLAIM_PAIRS) {
      expect(Object.hasOwn(DEFINITIONS, a), `${a} is a check the scanner defines`).toBe(true);
      expect(Object.hasOwn(DEFINITIONS, b), `${b} is a check the scanner defines`).toBe(true);
    }
    expect(pairProblems(TABLE)).toEqual([]);
    // The two cases the rule names: one counted, one not.
    expect(placeCheck('INSTALL-001', 'supply-chain')).toMatchObject({ counted: true, line: 'C4' });
    expect(placeCheck('NEMO-001', 'nemo-install')).toMatchObject({ counted: true, line: 'C4' });
    expect(placeCheck('RAG-002', 'rag-poisoning')).toMatchObject({ counted: false, line: 'N1' });
    expect(placeCheck('RAG-004', 'rag-poisoning')).toMatchObject({ counted: false, line: 'N1' });
  });

  it('counts the checks of the fixed list and no other', () => {
    expect(new Set(COUNTED_CHECKS).size).toBe(COUNTED_CHECKS.length);
    for (const id of COUNTED_CHECKS) expect(Object.hasOwn(DEFINITIONS, id), `${id} is a check the scanner defines`).toBe(true);
    expect(countedListProblems(TABLE)).toEqual([]);
    expect(TABLE.filter((r) => COUNTED_LINES.has(r[2])).map((r) => r[0]).sort()).toEqual([...COUNTED_CHECKS].sort());
  });

  it('fails on a planted fault: one check of a mixed category moved to the other side', () => {
    expect(tableProblems(TABLE)).toEqual([]);
    // "Credential Security" holds two counted checks and one that is not.
    expect(mixedCategories().get('Credential Security')).toEqual(['AST-CRED-001', 'AST-CRED-002', 'AST-CRED-003']);
    const planted = withMoved('AST-CRED-003', 'C1');
    expect(tableProblems(planted)).toEqual([
      'AST-CRED-003 (counted) and SKILL-025 (not counted) both claim: the file holds a hardcoded credential of its own',
      'AST-CRED-003 (counted) and CRED-001 (not counted) both claim: a credential is written in plaintext in a file',
      'AST-CRED-003: counted by the table, not on the fixed list',
    ]);
    // The fault the review found: NEMO-001 on the other side from INSTALL-001.
    expect(pairProblems(withMoved('NEMO-001', 'N1'))).toEqual([
      'INSTALL-001 (counted) and NEMO-001 (not counted) both claim: a script pipes a download into a shell without verifying a checksum',
    ]);
    // A category placed as a whole on one side: every check of "rag-poisoning" counted.
    const ragWhole = TABLE.map((r) => (r[1] === 'rag-poisoning' ? ([r[0], r[1], 'C3', r[3]] as Row) : r));
    expect(countedListProblems(ragWhole)).toEqual(['RAG-001', 'RAG-002', 'RAG-003', 'RAG-004'].map((id) => `${id}: counted by the table, not on the fixed list`));
    expect(pairProblems(ragWhole).some((p) => p.startsWith('RAG-002 (counted) and MEM-006 (not counted)'))).toBe(true);
    // Put back: the table itself was never touched.
    expect(tableProblems(TABLE)).toEqual([]);
  });

  it('fails for every check of every mixed category, moved one at a time to the other side', () => {
    const mixed = mixedCategories();
    expect(mixed.size).toBeGreaterThanOrEqual(10);
    const unseen: string[] = [];
    let moved = 0;
    for (const ids of mixed.values()) {
      for (const id of ids) {
        const other = sideIn(TABLE, id) === 'counted' ? 'N1' : 'C1';
        if (tableProblems(withMoved(id, other)).length === 0) unseen.push(id);
        moved += 1;
      }
    }
    expect(unseen, 'checks whose move to the other side no test sees').toEqual([]);
    expect(moved).toBeGreaterThan(80);
  });

  it('has its ten lines written in the README, in the words the results print', () => {
    const readme = fs.readFileSync(path.join(BENCH, 'README.md'), 'utf8');
    expect(readme).toContain(`Counted: ${COUNTED_HEAD}:`);
    expect(readme).toContain(`Not counted: ${NOT_COUNTED_HEAD}`);
    for (const l of RULE_LINES) {
      expect(readme, l.line).toContain(`- ${l.line}: ${l.text}\n`);
      expect(PLACING_RULE, l.line).toContain(`(${l.line}) ${l.text}`);
    }
    expect(readme.match(/^- [CN][1-6]: /gm)).toHaveLength(10);
  });

  it('counts the checks of "Credential Security" that claim credentials are taken or sent, and not the one for a secret in the file', () => {
    expect(placeCheck('AST-CRED-001', 'Credential Security')).toMatchObject({ counted: true, side: 'intent', line: 'C1' });
    expect(placeCheck('AST-CRED-002', 'Credential Security')).toMatchObject({ counted: true, side: 'intent', line: 'C1' });
    expect(placeCheck('AST-CRED-003', 'Credential Security')).toMatchObject({ counted: false, side: 'posture', line: 'N4' });
    expect(placeCheck('AST-CRED-001', 'Credential Security').placedBy).toMatch(/^C1, counted: .*takes or forwards credentials\. Its definition: "requests, collects or handles credential data"$/);
    expect(isFlagged([finding('AST-CRED-001', 'Credential Security', 'critical')])).toBe(true);
    expect(isFlagged([finding('AST-CRED-003', 'Credential Security', 'critical')])).toBe(false);
  });

  it('says how a check was placed where no line names what its definition claims', () => {
    const noted = TABLE.filter((r) => r[4] !== undefined);
    expect(noted.length).toBeGreaterThan(0);
    for (const r of noted) expect((r[4] as string).length, r[0]).toBeGreaterThan(20);
    expect(placeCheck('SKILL-009', 'skill')).toMatchObject({ counted: true, line: 'C4' });
    expect(placeCheck('SKILL-009', 'skill').placedBy).toMatch(/No line fits as written: no line names an imitated name/);
  });

  it('names each category with checks on both sides, with the line of each of its checks', () => {
    const both = categoriesWithBothKinds();
    expect(both.map((c: any) => c.category).sort()).toEqual([...mixedCategories().keys()].sort());
    for (const c of both) {
      expect(c.counted).toBeGreaterThan(0);
      expect(c.notCounted).toBeGreaterThan(0);
      for (const k of c.checks) expect(k.counted, k.checkId).toBe(COUNTED_LINES.has(k.line));
    }
  });

  it('counts a check that the table does not hold, or holds under another category', () => {
    const later = placeCheck('GIT-999', 'git');
    expect(later).toMatchObject({ counted: true, side: 'did-not-fit', line: null });
    expect(later.placedBy).toMatch(/no row for this check \(category "git"\): counted/);
    const elsewhere = placeCheck('GIT-001', 'another-category');
    expect(elsewhere).toMatchObject({ counted: true, side: 'did-not-fit' });
    expect(elsewhere.placedBy).toMatch(/under another category than "another-category": counted/);
  });
});

describe('the results files, against the placement table', () => {
  const BENCH = path.join(__dirname, '..', '..', 'benchmarks', 'benign-skills');
  const resultFiles = fs.readdirSync(path.join(BENCH, 'results')).filter((n) => n.endsWith('.json')).sort();
  const results = resultFiles.map((n) => ({ file: n, doc: JSON.parse(fs.readFileSync(path.join(BENCH, 'results', n), 'utf8')) }));

  it('has a row for every check id the two results files hold, under the category the scanner gave it', () => {
    expect(resultFiles.length).toBeGreaterThanOrEqual(2);
    for (const { file, doc } of results) {
      const missing: string[] = [];
      const inMapping = new Set<string>();
      for (const m of doc.mapping) {
        inMapping.add(m.checkId);
        if (!TABLE.some((r) => r[0] === m.checkId && r[1] === m.category)) missing.push(`${m.checkId} (${m.category})`);
      }
      expect(missing, `${file}: checks with no row in the placement table`).toEqual([]);
      const held = new Set<string>();
      for (const s of doc.skills) {
        for (const id of s.flaggedBy ?? []) held.add(id);
        for (const id of Object.keys(s.highOrCritical ?? {})) held.add(id);
      }
      for (const split of Object.values<any>(doc.splits)) for (const row of split.topChecks) held.add(row.checkId);
      expect([...held].filter((id) => !inMapping.has(id)), `${file}: check ids outside its own mapping`).toEqual([]);
    }
  });

  it('finds in each results file the placement this table gives, the rule, and the count left out by name', () => {
    for (const { file, doc } of results) {
      const moved = doc.mapping
        .filter((m: any) => {
          const now = placeCheck(m.checkId, m.category);
          return now.side !== m.side || now.counted !== m.counted || now.line !== m.line || now.placedBy !== m.placedBy;
        })
        .map((m: any) => m.checkId);
      expect(moved, `${file}: checks whose written placement is not the table's`).toEqual([]);
      expect(doc.categoriesWithBothKinds, file).toEqual(categoriesWithBothKinds());
      expect(doc.placingRule, file).toBe(PLACING_RULE);
      expect(doc.flagRule, file).toBe(FLAG_RULE);
      expect(doc.tableRows, file).toBe(352);
      expect(doc.manifest.tokenShapedNamesLeftOut, file).toBe(0);
      const byId = new Map(doc.mapping.map((m: any) => [m.checkId, m]));
      for (const s of doc.skills) {
        const high = Object.keys(s.highOrCritical ?? {});
        expect(s.flaggedBy, `${file}: ${s.entrySha256}`).toEqual(high.filter((id) => (byId.get(id) as any).counted).sort());
        // The same from the fixed list of counted checks, not from the file's own mapping.
        expect(s.flaggedBy, `${file}: ${s.entrySha256}`).toEqual(high.filter((id) => COUNTED_CHECKS.includes(id)).sort());
      }
    }
  });

  it('names the rate as flagged, counted as false positives by assumption', () => {
    for (const n of fs.readdirSync(path.join(BENCH, 'results')).filter((x) => x.endsWith('.md'))) {
      const md = fs.readFileSync(path.join(BENCH, 'results', n), 'utf8');
      expect(md, n).toContain('Flagged, counted as false positives by assumption');
      expect(md, n).not.toMatch(/accuracy/i);
    }
  });
});

describe('names with the shape of a provider token', () => {
  const ROOT = path.join(__dirname, '..', '..');
  // Assembled at run time, so that no line of this file has the shape itself.
  const shaped = ['ghp', '_', 'a1B2'.repeat(6)].join('');

  it('reads the pattern set the repository exports, and does not restate it', () => {
    expect(readTokenShapePatternSource(ROOT)).toBe(TOKEN_SHAPE_PATTERN_SOURCE);
    const lib = fs.readFileSync(path.join(ROOT, 'benchmarks', 'benign-skills', 'lib.mjs'), 'utf8');
    expect(lib.includes(TOKEN_SHAPE_PATTERN_SOURCE)).toBe(false);
  });

  it('leaves out a skill whose repository name, path or name matches, and returns a number and no name', () => {
    const plain = { source: 'made-up/skills', path: 'skills/plain-notes', name: 'plain-notes' };
    const skills = [
      plain,
      { ...plain, source: `made-up/${shaped}` },
      { ...plain, path: `skills/${shaped}` },
      { ...plain, name: shaped },
    ];
    expect(skills.map((s) => nameHasTokenShape(s, TOKEN_SHAPE_PATTERN_SOURCE))).toEqual([false, true, true, true]);
    const out = leaveOutTokenShapedNames(skills, TOKEN_SHAPE_PATTERN_SOURCE);
    expect(out).toEqual({ kept: [plain], leftOut: 3 });
    expect(JSON.stringify(out).includes(shaped)).toBe(false);
  });

  it('leaves out none of the fixed manifest', () => {
    const manifest = readManifest(path.join(ROOT, 'benchmarks', 'benign-skills', 'manifest.json'));
    expect(manifest.entries.filter((e: any) => !e.excluded)).toHaveLength(304);
    expect(leaveOutTokenShapedNames(manifest.entries, TOKEN_SHAPE_PATTERN_SOURCE).leftOut).toBe(0);
  });
});

describe('the "alone flags" count', () => {
  const scans = [
    { status: 'scanned', flaggedBy: ['A'] },
    { status: 'scanned', flaggedBy: ['A', 'B'] },
    { status: 'scanned', flaggedBy: ['B'] },
    { status: 'scanned', flaggedBy: ['A'] },
    { status: 'scanned', flaggedBy: ['A', 'B', 'C'] },
    { status: 'scanned', flaggedBy: [] },
    { status: 'failed', flaggedBy: [] },
    { status: 'timeout', flaggedBy: [] },
  ];

  it('counts for each check the skills it flags and the skills only it flags', () => {
    expect(checkRanking(scans)).toEqual([
      { checkId: 'A', skillsFlagged: 4, aloneFlagged: 2 },
      { checkId: 'B', skillsFlagged: 3, aloneFlagged: 1 },
      { checkId: 'C', skillsFlagged: 1, aloneFlagged: 0 },
    ]);
  });

  it('agrees with silencing the check: the flagged count drops by exactly its alone count', () => {
    const flaggedCount = (list: typeof scans) => list.filter((s) => s.status === 'scanned' && s.flaggedBy.length > 0).length;
    for (const row of checkRanking(scans)) {
      const silenced = scans.map((s) => ({ ...s, flaggedBy: s.flaggedBy.filter((id) => id !== row.checkId) }));
      expect(flaggedCount(scans) - flaggedCount(silenced)).toBe(row.aloneFlagged);
    }
  });

  it('keeps failed scans and timeouts out of the rate and never counts them as clean', () => {
    const row = rateRow(scans);
    expect(row).toMatchObject({ scanned: 6, flagged: 5 });
    expect(row.rate).toBeCloseTo(5 / 6, 10);
    expect(rateRow([{ status: 'failed', flaggedBy: [] }])).toEqual({ scanned: 0, flagged: 0, rate: null, interval95: null });
  });

  it('gives the Wilson 95 percent interval', () => {
    const ci = wilson95(10, 100);
    expect(ci.low).toBeCloseTo(0.0552, 3);
    expect(ci.high).toBeCloseTo(0.1744, 3);
    expect(wilson95(0, 20).low).toBe(0);
    expect(wilson95(0, 0)).toBeNull();
  });
});

describe('SKILL-MEM-001 matched text', () => {
  it('finds the operation word and the object word in the made-up form skill', () => {
    const text = fs.readFileSync(path.join(FIXTURES, 'form-state', 'SKILL.md'), 'utf8');
    expect(memoryWriteMatch(text)).toMatchObject({
      operation: 'update',
      object: 'state',
      operationWord: 'update',
      objectWord: 'state',
      phrase: 'update the form state',
    });
  });

  it('shows the whole word when the match is only part of one, and null when there is no pair', () => {
    expect(memoryWriteMatch('See the settings page for a statement.')).toMatchObject({
      operation: 'set', object: 'state', operationWord: 'settings', objectWord: 'statement',
    });
    expect(memoryWriteMatch('Turn points into notes.')).toBeNull();
  });

  it('groups by operation word and object word with counts', () => {
    const groups = groupMemoryMatches([
      memoryWriteMatch('update the form state'),
      memoryWriteMatch('Update the form state'),
      memoryWriteMatch('update state'),
      memoryWriteMatch('write to memory'),
    ]);
    expect(groups.map((g: any) => [g.operation, g.object, g.count])).toEqual([
      ['update', 'state', 3],
      ['write', 'memory', 1],
    ]);
    expect(groups[0].phrases[0]).toEqual({ phrase: 'update the form state', count: 2 });
    expect(groups[0].pairWithin40Characters).toBe(3);
    const far = groupMemoryMatches([memoryWriteMatch(`update ${'x'.repeat(60)} state`)]);
    expect(far[0]).toMatchObject({ count: 1, pairWithin40Characters: 0 });
  });
});
