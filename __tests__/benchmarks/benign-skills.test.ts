/**
 * The benign-skill benchmark's own parts, on small made-up skills kept in
 * __tests__/benchmarks/fixtures/benign-skills: the manifest reader, the sha256
 * check, the split, the one rule that decides "flagged", the counts by
 * severity, the table by check with its "alone flags" count, and the rule for
 * names with the shape of a provider token. No scan runs here and nothing is
 * fetched: scan-outcomes.json beside the made-up skills holds made-up
 * findings.
 *
 * A results set is made here from those made-up skills, in a temporary folder
 * and through the writer the command uses, and read back: every figure of a
 * Markdown table is the one in the results file beside it, the figures of a
 * results file are the ones its per-skill rows give, and no results file
 * carries a side, a claim or an exception for any check.
 *
 * A reading is not committed: the command writes under the ignored .cache/,
 * and neither the benchmark's folder nor its README holds one.
 */
import { describe, it, expect, afterAll, beforeAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as zlib from 'node:zlib';
import { execFileSync, spawnSync } from 'node:child_process';
import { tempDir, removeTempDirs } from '../helpers/temp-dir';
import { assertDistFreshIfPresent } from '../helpers/dist-freshness';
import { gitFreeEnv } from '../helpers/throwaway-repo';
import { TOKEN_SHAPE_PATTERN_SOURCE } from '../helpers/token-shape-guard';
import {
  sha256, entrySha256, splitOf, validateManifest, readManifest, verifyEntryFiles, listFiles,
  isFlagged, flaggingChecks, findingsSummary, checkRanking, rateRow, severityRow, byCheckTable, wilson95, highOrCriticalChecks,
  memoryWriteMatch, groupMemoryMatches, frontMatterFields, FLAG_RULE, FLAGGED_NAME, NOT_DECIDED, BY_CHECK_FIELDS, writeManifest,
  readTokenShapePatternSource, nameHasTokenShape, leaveOutTokenShapedNames,
  // @ts-ignore -- a plain ES module with no declaration file
} from '../../benchmarks/benign-skills/lib.mjs';
import {
  FIGURE_HEAD, SEVERITY_HEAD, BY_CHECK_HEAD, NO_DEFINITION, figureRow, severityLine, byCheckLine, statedCell, renderMarkdown,
  RESULTS, readingDocument, writeReading,
  // @ts-ignore -- a plain ES module with no declaration file
} from '../../benchmarks/benign-skills/run.mjs';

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

const BENCH = path.join(__dirname, '..', '..', 'benchmarks', 'benign-skills');

type Outcome = { name: string; split: string; status: string; findings?: any[] };
type Outcomes = { definitions: Record<string, { name: string; description: string }>; skills: Outcome[] };

/** The made-up scan outcomes, read from the fixture each time so that a test may change its own copy. */
function outcomes(): Outcomes {
  return JSON.parse(fs.readFileSync(path.join(FIXTURES, 'scan-outcomes.json'), 'utf8'));
}

/** The rows the command keeps for those outcomes: what a results file holds for each skill. */
function keptRows(o: Outcomes): any[] {
  return o.skills.map((s) => (s.status === 'scanned'
    ? { name: s.name, split: s.split, status: s.status, ...findingsSummary(s.findings) }
    : { name: s.name, split: s.split, status: s.status }));
}

const ofSplit = (rows: any[], split: string) => rows.filter((r) => r.split === split);

// This file names dist/cli.js, as the place of a stand-in in a folder of its
// own; every suite that names it asserts that a build that is present is fresh.
beforeAll(assertDistFreshIfPresent);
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
  it('is written once: one sentence, one name for the figure, and one place in the code that reads the severities', () => {
    expect(FLAGGED_NAME).toBe('Flagged, counted as false positives by assumption');
    expect(FLAG_RULE).toBe('Flagged: the skill has at least one finding of severity high or critical, in any check.');
    const lib = fs.readFileSync(path.join(BENCH, 'lib.mjs'), 'utf8');
    const run = fs.readFileSync(path.join(BENCH, 'run.mjs'), 'utf8');
    expect(lib.split(FLAG_RULE).length - 1).toBe(1);
    expect(run.includes(FLAG_RULE)).toBe(false);
    expect(lib.match(/'(high|critical)'/g)).toEqual(["'high'", "'critical'"]);
    expect(run.match(/['"](high|critical)['"]/g)).toBeNull();
    expect(lib.match(/FLAG_SEVERITIES\.has\(/g)).toHaveLength(1);
  });

  it('flags on a high or critical finding of any check, and on nothing else', () => {
    expect(isFlagged([finding('SKILL-MEM-001', 'skill-memory', 'high')])).toBe(true);
    expect(isFlagged([finding('SKILL-001', 'skill', 'critical')])).toBe(true);
    expect(isFlagged([finding('GIT-001', 'git', 'HIGH')])).toBe(true);
    expect(isFlagged([finding('NEW-001', 'a-category-added-later', 'high')])).toBe(true);
    expect(isFlagged([finding('SKILL-002', 'skill', 'medium')])).toBe(false);
    expect(isFlagged([finding('SKILL-002', 'skill', 'low')])).toBe(false);
    expect(isFlagged([finding('SKILL-002', 'skill', 'critical', true)])).toBe(false);
    expect(isFlagged([])).toBe(false);
  });

  it('names each flagging check once', () => {
    const findings = [
      finding('SKILL-006', 'skill', 'high'),
      finding('SKILL-006', 'skill', 'critical'),
      finding('SKILL-MEM-001', 'skill-memory', 'high'),
      finding('SKILL-001', 'skill', 'high'),
      finding('SKILL-003', 'skill', 'medium'),
    ];
    expect(flaggingChecks(findings)).toEqual(['SKILL-001', 'SKILL-006', 'SKILL-MEM-001']);
    expect(findingsSummary(findings)).toEqual({
      failedFindings: 5,
      bySeverity: { critical: 1, high: 3, medium: 1 },
      highOrCritical: { 'SKILL-001': { high: 1 }, 'SKILL-006': { critical: 1, high: 1 }, 'SKILL-MEM-001': { high: 1 } },
    });
  });

  it('flags the made-up skills that have a high or critical finding, and no other', () => {
    const o = outcomes();
    const flagged = o.skills.filter((s) => s.status === 'scanned' && isFlagged(s.findings)).map((s) => s.name);
    expect(flagged).toEqual(['form-state', 'made-up-c', 'made-up-d', 'made-up-g', 'made-up-h']);
    // plain-notes has a medium finding, a low one and a critical check that passed: not flagged.
    expect(isFlagged(o.skills.find((s) => s.name === 'plain-notes')!.findings)).toBe(false);
    const rows = keptRows(o);
    // A skill is flagged exactly when the row the command keeps names a check.
    for (const s of o.skills.filter((x) => x.status === 'scanned')) {
      expect(highOrCriticalChecks(rows.find((r) => r.name === s.name)).length > 0, s.name).toBe(isFlagged(s.findings));
    }
    expect(rateRow(ofSplit(rows, 'dev'))).toEqual({ scanned: 5, flagged: 3, rate: 3 / 5, interval95: wilson95(3, 5) });
    expect(rateRow(ofSplit(rows, 'held-out'))).toEqual({ scanned: 3, flagged: 2, rate: 2 / 3, interval95: wilson95(2, 3) });
  });

  it('stops flagging a made-up skill when its one high finding is lowered below high', () => {
    const o = outcomes();
    const own = o.skills.find((s) => s.name === 'form-state')!;
    expect(own.findings!.map((f) => f.severity)).toEqual(['high', 'medium']);
    own.findings![0].severity = 'medium';
    expect(isFlagged(own.findings)).toBe(false);
    expect(rateRow(ofSplit(keptRows(o), 'dev'))).toMatchObject({ scanned: 5, flagged: 2 });
  });

  it('keeps failed scans and timeouts out of the rate and never counts them as clean', () => {
    const rows = keptRows(outcomes());
    expect(ofSplit(rows, 'dev')).toHaveLength(6);
    expect(ofSplit(rows, 'held-out')).toHaveLength(4);
    expect(rateRow(ofSplit(rows, 'dev')).scanned).toBe(5);
    expect(rateRow(ofSplit(rows, 'held-out')).scanned).toBe(3);
    expect(rateRow([{ status: 'failed' }])).toEqual({ scanned: 0, flagged: 0, rate: null, interval95: null });
  });

  it('gives the Wilson 95 percent interval', () => {
    const ci = wilson95(10, 100);
    expect(ci.low).toBeCloseTo(0.0552, 3);
    expect(ci.high).toBeCloseTo(0.1744, 3);
    expect(wilson95(0, 20).low).toBe(0);
    expect(wilson95(0, 0)).toBeNull();
  });
});

describe('the counts by severity', () => {
  it('counts the made-up skills with a finding at critical, at high or critical, and at any severity', () => {
    const rows = keptRows(outcomes());
    const part = (k: number, n: number) => ({ skills: k, rate: k / n, interval95: wilson95(k, n) });
    expect(severityRow(ofSplit(rows, 'dev'))).toEqual({ scanned: 5, critical: part(2, 5), highOrCritical: part(3, 5), anySeverity: part(4, 5) });
    expect(severityRow(ofSplit(rows, 'held-out'))).toEqual({ scanned: 3, critical: part(1, 3), highOrCritical: part(2, 3), anySeverity: part(3, 3) });
  });

  it('has the figure itself as its middle count, and each count no larger than the next', () => {
    const rows = keptRows(outcomes());
    for (const split of ['dev', 'held-out']) {
      const own = ofSplit(rows, split);
      const x = severityRow(own);
      expect(x.highOrCritical.skills, split).toBe(rateRow(own).flagged);
      expect(x.critical.skills, split).toBeLessThanOrEqual(x.highOrCritical.skills);
      expect(x.highOrCritical.skills, split).toBeLessThanOrEqual(x.anySeverity.skills);
    }
    expect(severityRow([{ status: 'timeout' }])).toEqual({
      scanned: 0,
      critical: { skills: 0, rate: null, interval95: null },
      highOrCritical: { skills: 0, rate: null, interval95: null },
      anySeverity: { skills: 0, rate: null, interval95: null },
    });
  });
});

describe('the table by check and its "alone flags" count', () => {
  const scans = [
    { status: 'scanned', highOrCritical: { A: { high: 1 } } },
    { status: 'scanned', highOrCritical: { A: { high: 2 }, B: { critical: 1 } } },
    { status: 'scanned', highOrCritical: { B: { critical: 1 } } },
    { status: 'scanned', highOrCritical: { A: { high: 1 } } },
    { status: 'scanned', highOrCritical: { A: { high: 1 }, B: { critical: 1 }, C: { high: 3 } } },
    { status: 'scanned', highOrCritical: {} },
    { status: 'failed' },
    { status: 'timeout' },
  ] as Array<{ status: string; highOrCritical?: Record<string, Record<string, number>> }>;

  it('counts for each check the skills it flags and the skills only it flags', () => {
    expect(checkRanking(scans)).toEqual([
      { checkId: 'A', skillsFlagged: 4, aloneFlagged: 2 },
      { checkId: 'B', skillsFlagged: 3, aloneFlagged: 1 },
      { checkId: 'C', skillsFlagged: 1, aloneFlagged: 0 },
    ]);
  });

  it('agrees with silencing the check: the flagged count drops by exactly its alone count', () => {
    const flaggedCount = (list: typeof scans) => rateRow(list).flagged;
    for (const row of checkRanking(scans)) {
      const silenced = scans.map((s) => ({ ...s, highOrCritical: s.highOrCritical && Object.fromEntries(Object.entries(s.highOrCritical).filter(([id]) => id !== row.checkId)) }));
      expect(flaggedCount(scans) - flaggedCount(silenced)).toBe(row.aloneFlagged);
    }
  });

  it('gives, for the made-up skills, each check that flags with its dev and held-out counts, sorted by the dev count', () => {
    const o = outcomes();
    expect(byCheckTable(keptRows(o), o.definitions)).toEqual([
      { checkId: 'MADE-UP-001', severity: 'high', dev: { skills: 2, alone: 1 }, heldOut: { skills: 2, alone: 1 }, name: 'Made-up check one', description: 'Says a | b in its own words, kept as they are.' },
      { checkId: 'MADE-UP-003', severity: 'critical, high', dev: { skills: 1, alone: 1 }, heldOut: { skills: 1, alone: 0 }, name: null, description: null },
      { checkId: 'MADE-UP-002', severity: 'critical', dev: { skills: 1, alone: 0 }, heldOut: { skills: 0, alone: 0 }, name: 'Made-up check two', description: 'A second made-up description.' },
    ]);
  });

  it('agrees, for the made-up skills, with silencing each check in the findings themselves', () => {
    const o = outcomes();
    const table = byCheckTable(keptRows(o), o.definitions);
    for (const row of table) {
      const silenced: Outcomes = { ...o, skills: o.skills.map((s) => ({ ...s, findings: s.findings?.filter((f) => f.checkId !== row.checkId) })) };
      for (const [split, cell] of [['dev', row.dev], ['held-out', row.heldOut]] as const) {
        const before = rateRow(ofSplit(keptRows(o), split)).flagged;
        const after = rateRow(ofSplit(keptRows(silenced), split)).flagged;
        expect(before - after, `${row.checkId} ${split}`).toBe(cell.alone);
      }
    }
  });

  it('holds only checks that flag, and copies each name and description from the list it is given, with nothing added', () => {
    const o = outcomes();
    const table = byCheckTable(keptRows(o), o.definitions);
    // MADE-UP-004 and MADE-UP-005 have findings below high only: they are not in the table.
    expect(table.map((r: any) => r.checkId).sort()).toEqual(['MADE-UP-001', 'MADE-UP-002', 'MADE-UP-003']);
    for (const row of table) {
      expect(Object.keys(row), row.checkId).toEqual(BY_CHECK_FIELDS);
      expect(row.name, row.checkId).toBe(o.definitions[row.checkId]?.name ?? null);
      expect(row.description, row.checkId).toBe(o.definitions[row.checkId]?.description ?? null);
    }
    expect(BY_CHECK_FIELDS).toEqual(['checkId', 'severity', 'dev', 'heldOut', 'name', 'description']);
    // In a Markdown cell the words are the same; only the cell separator is escaped.
    expect(statedCell('Says a | b in its own words, kept as they are.')).toBe('Says a \\| b in its own words, kept as they are.');
    expect(byCheckLine(1, table[0])).toBe('| 1 | MADE-UP-001 | 2 | 1 | 2 | 1 | high | Made-up check one | Says a \\| b in its own words, kept as they are. |');
    expect(byCheckLine(2, table[1])).toBe('| 2 | MADE-UP-003 | 1 | 1 | 1 | 0 | critical, high | (no entry in a check list of this version) | (no entry in a check list of this version) |');
  });
});

// ---------------------------------------------------------------------------
// The results files of the made-up skills, and the README
// ---------------------------------------------------------------------------

const pct = (x: number) => `${(100 * x).toFixed(1)}%`;
const span = (ci: { low: number; high: number }) => `${pct(ci.low)} to ${pct(ci.high)}`;
/** The cells of one Markdown table row; an escaped separator stays inside its cell. */
const cells = (line: string) => line.replace(/^\| /, '').replace(/ \|$/, '').split(/ (?<!\\)\| /).map((c) => c.replace(/\\\|/g, '|'));
/** The data rows of the table that starts at `head` in `text`. */
function rowsUnder(text: string, head: string): string[] {
  const lines = text.split('\n');
  const at = lines.indexOf(head);
  if (at === -1) return [];
  const out: string[] = [];
  for (let i = at + 2; i < lines.length && lines[i].startsWith('|'); i += 1) out.push(lines[i]);
  return out;
}

/** Where a results document holds a field that says which side a check is on, what it claims or why it is excepted. */
const JUDGEMENT_FIELD = /^(side|sides|claim|claims|claimtext|byclaim.*|.*byclaim|exception|exceptions|counted|notcounted|mapping|placement|placedby|placingrule|doubtrule|doubtwords|note|reason|noentry|posture|hostile|categorieswithbothkinds|tablerows|tableagainstdefinitions)$/;
function judgementFields(value: unknown, at: string, found: string[] = []): string[] {
  if (Array.isArray(value)) value.forEach((v, i) => judgementFields(v, `${at}[${i}]`, found));
  else if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      // The keys of highOrCritical are check ids, not fields.
      if (!at.endsWith('.highOrCritical') && JUDGEMENT_FIELD.test(k.toLowerCase())) found.push(`${at}.${k}`);
      judgementFields(v, `${at}.${k}`, found);
    }
  }
  return found;
}

/**
 * Two readings of the made-up skills, written to `dir` as the command writes
 * its own: one of a version that ships a check list, one of a version that
 * ships none.
 */
function writeMadeUpReadings(dir: string): void {
  const o = outcomes();
  const scans = keptRows(o).map((row) => ({
    source: 'made-up/skills', path: `skills/${row.name}`, entrySha256: sha256(row.name), ...row,
    ...(row.status === 'scanned' ? { exitCode: 0 } : { detail: `made-up: ${row.status}` }),
  }));
  const manifest = manifestOf(scans.map((s) => ({ source: s.source })));
  manifest.rule.assumption = 'made up';
  const text = fs.readFileSync(path.join(FIXTURES, 'form-state', 'SKILL.md'), 'utf8');
  const memMatches = { dev: [{ source: 'made-up/skills', path: 'skills/form-state', file: 'SKILL.md', ...memoryWriteMatch(text) }], 'held-out': [] };
  for (const [version, definitions] of [['0.0.1', null], ['0.0.2+dev.made-up', o.definitions]] as const) {
    writeReading(readingDocument({ reading: `made-up scanner ${version}`, version, scans, memMatches, definitions, manifest, tokenShapedNamesLeftOut: 0 }), dir);
  }
}

describe('the results files', () => {
  // Each reading is <version>.json with its per-skill rows beside it in <version>.skills.json: read as one document.
  // They are written before the first test, not while the file is collected: collecting leaves no folder behind.
  let dir: string;
  let resultFiles: string[];
  let results: Array<{ file: string; doc: any; rows: any; md: string; skills: any[] }>;
  beforeAll(() => {
    dir = path.join(tempDir('bench-benign-results-'), 'results');
    writeMadeUpReadings(dir);
    resultFiles = fs.readdirSync(dir).filter((n) => n.endsWith('.json') && !n.endsWith('.skills.json')).sort();
    results = resultFiles.map((n) => {
      const doc = JSON.parse(fs.readFileSync(path.join(dir, n), 'utf8'));
      const rows = JSON.parse(fs.readFileSync(path.join(dir, doc.skillsFile), 'utf8'));
      const md = fs.readFileSync(path.join(dir, n.replace(/\.json$/, '.md')), 'utf8');
      return { file: n, doc, rows, md, skills: rows.skills as any[] };
    });
  });
  const readme = fs.readFileSync(path.join(BENCH, 'README.md'), 'utf8');

  it('are two readings, each a results file, its per-skill rows and its Markdown, and nothing else', () => {
    expect(resultFiles).toEqual(['0.0.1.json', '0.0.2+dev.made-up.json']);
    const want = resultFiles.flatMap((n) => [n, n.replace(/\.json$/, '.md'), n.replace(/\.json$/, '.skills.json')]).sort();
    expect(fs.readdirSync(dir).sort()).toEqual(want);
    for (const { file, doc, rows } of results) {
      expect(doc.skillsFile, file).toBe(file.replace(/\.json$/, '.skills.json'));
      expect(rows.scannerVersion, file).toBe(doc.scannerVersion);
      expect(doc.manifest.tokenShapedNamesLeftOut, file).toBe(0);
    }
  });

  it('carry no side, claim or exception field for any check', () => {
    for (const { file, doc, rows } of results) {
      expect(judgementFields(doc, file), file).toEqual([]);
      expect(judgementFields(rows, doc.skillsFile), doc.skillsFile).toEqual([]);
      expect(Object.keys(doc), file).toEqual([
        'benchmark', 'reading', 'scannerVersion', 'ranOn', 'command', 'figure', 'flagRule', 'assumption', 'notDecided', 'manifest',
        'memoryWriteNote', 'definitionsFrom', 'splits', 'byCheck', 'memoryWriteMatches', 'skillsFile',
      ]);
      expect(doc.byCheck.length, file).toBeGreaterThan(0);
      for (const row of doc.byCheck) expect(Object.keys(row), `${file}: ${row.checkId}`).toEqual(BY_CHECK_FIELDS);
      for (const s of rows.skills) {
        const extra = Object.keys(s).filter((k) => !['source', 'path', 'name', 'split', 'entrySha256', 'status', 'detail', 'exitCode', 'failedFindings', 'bySeverity', 'highOrCritical'].includes(k));
        expect(extra, `${doc.skillsFile}: ${s.entrySha256}`).toEqual([]);
      }
    }
    // The reader works: it finds such a field at any depth, and reads a check id for what it is.
    expect(judgementFields({ byCheck: [{ checkId: 'A', side: 'x' }], splits: { dev: { byClaim: {} } } }, 'doc')).toEqual(['doc.byCheck[0].side', 'doc.splits.dev.byClaim']);
    expect(judgementFields({ skills: [{ highOrCritical: { CLAIM: { high: 1 } }, flaggedByClaim: [] }] }, 'doc')).toEqual(['doc.skills[0].flaggedByClaim']);
  });

  it('name the figure in full, print the one rule, and say what the measure does not decide', () => {
    for (const { file, doc, md } of results) {
      expect(doc.figure, file).toBe(FLAGGED_NAME);
      expect(doc.flagRule, file).toBe(FLAG_RULE);
      expect(doc.notDecided, file).toBe(NOT_DECIDED);
      expect(md, file).toContain(`\n${NOT_DECIDED}\n`);
      // The rule stands in the heading of each of the three tables it decides.
      for (const [section, head] of [[`## (a) ${FLAGGED_NAME}`, FIGURE_HEAD], ['## (b) By severity', SEVERITY_HEAD], ['## (c) By check', BY_CHECK_HEAD]]) {
        const a = md.indexOf(`${section}\n`);
        expect(a, `${file}: ${section}`).toBeGreaterThan(-1);
        const block = md.slice(a, md.indexOf('\n## ', a + 1));
        expect(block.indexOf(FLAG_RULE), `${file}: ${section}`).toBeGreaterThan(-1);
        expect(block.indexOf(FLAG_RULE), `${file}: ${section}`).toBeLessThan(block.indexOf(head));
      }
      expect(FIGURE_HEAD).toContain(`| ${FLAGGED_NAME} |`);
      expect(SEVERITY_HEAD).toContain(FLAGGED_NAME.toLowerCase());
      expect(md, file).not.toMatch(/accuracy/i);
    }
    expect(readme).not.toMatch(/accuracy/i);
  });

  it('hold, for dev and held-out, the figures their own per-skill rows give', () => {
    for (const { file, doc, skills } of results) {
      for (const split of ['dev', 'held-out']) {
        const x = doc.splits[split];
        const own = ofSplit(skills, split);
        const scanned = own.filter((s) => s.status === 'scanned');
        expect(x.inManifest, `${file} ${split}`).toBe(own.length);
        expect(x.scanned, `${file} ${split}`).toBe(scanned.length);
        // The rule, read here from the rows: at least one check with a high or critical finding.
        const flagged = scanned.filter((s) => Object.keys(s.highOrCritical).length > 0).length;
        expect(x.flagged, `${file} ${split}`).toBe(flagged);
        expect(x.rate, `${file} ${split}`).toBeCloseTo(flagged / scanned.length, 10);
        expect(x.interval95, `${file} ${split}`).toEqual(wilson95(flagged, scanned.length));
        const critical = scanned.filter((s) => Object.values<any>(s.highOrCritical).some((c) => (c.critical ?? 0) > 0)).length;
        const any = scanned.filter((s) => s.failedFindings > 0).length;
        expect([x.bySeverity.scanned, x.bySeverity.critical.skills, x.bySeverity.highOrCritical.skills, x.bySeverity.anySeverity.skills], `${file} ${split}`)
          .toEqual([scanned.length, critical, flagged, any]);
        expect(x.bySeverity, `${file} ${split}`).toEqual(severityRow(own));
        for (const s of scanned) {
          const high = Object.values<any>(s.highOrCritical).reduce((n, c) => n + (c.high ?? 0) + (c.critical ?? 0), 0);
          expect((s.bySeverity.high ?? 0) + (s.bySeverity.critical ?? 0), `${file}: ${s.entrySha256}`).toBe(high);
          expect(Object.values<number>(s.bySeverity).reduce((n, c) => n + c, 0), `${file}: ${s.entrySha256}`).toBe(s.failedFindings);
        }
        const n = x.notScanned;
        expect(n.failed + n.timeout + n.changedUpstream + n.notFetched, `${file} ${split}`).toBe(own.length - scanned.length);
        expect(n.list, `${file} ${split}`).toHaveLength(own.length - scanned.length);
      }
    }
  });

  it('hold, in the table by check, the counts their own per-skill rows give, every check that flags, sorted by the dev count', () => {
    for (const { file, doc, skills } of results) {
      const stated = Object.fromEntries(doc.byCheck.map((r: any) => [r.checkId, { name: r.name, description: r.description }]));
      expect(doc.byCheck, file).toEqual(byCheckTable(skills, stated));
      // The alone count, read here from the rows without the function under test.
      for (const row of doc.byCheck) {
        for (const [split, cell] of [['dev', row.dev], ['held-out', row.heldOut]] as const) {
          const own = ofSplit(skills, split).filter((s) => s.status === 'scanned' && Object.hasOwn(s.highOrCritical, row.checkId));
          expect(cell.skills, `${file}: ${row.checkId} ${split}`).toBe(own.length);
          expect(cell.alone, `${file}: ${row.checkId} ${split}`).toBe(own.filter((s) => Object.keys(s.highOrCritical).length === 1).length);
        }
        expect(row.dev.skills + row.heldOut.skills, `${file}: ${row.checkId}`).toBeGreaterThan(0);
        expect(row.severity, `${file}: ${row.checkId}`).toMatch(/^(critical|high|critical, high)$/);
      }
      // A reading has the words of its own version's check list for every row, or for none and says so.
      // (MADE-UP-003 is the one check the made-up list does not define.)
      const withWords = doc.byCheck.filter((r: any) => typeof r.name === 'string' && typeof r.description === 'string').length;
      const without = doc.byCheck.filter((r: any) => r.name === null && r.description === null).length;
      expect(withWords + without, file).toBe(doc.byCheck.length);
      if (/ships no check list/.test(doc.definitionsFrom)) expect(withWords, file).toBe(0);
      else {
        expect(doc.definitionsFrom, file).toMatch(/^the name and the description of each check are those of CHECK_DEFINITIONS in dist\/hardening\/check-definitions\.js of this scanner version, which defines \d+ checks$/);
        expect(doc.byCheck.filter((r: any) => r.name === null).map((r: any) => r.checkId), file).toEqual(['MADE-UP-003']);
      }
      const flagging = new Set(skills.flatMap((s) => Object.keys(s.highOrCritical ?? {})));
      expect(new Set(doc.byCheck.map((r: any) => r.checkId)), file).toEqual(flagging);
      const dev = doc.byCheck.map((r: any) => r.dev.skills);
      expect(dev, file).toEqual([...dev].sort((a, b) => b - a));
    }
  });

  it('have in each Markdown table the figures of the results file beside it', () => {
    for (const { file, doc, md } of results) {
      const a = rowsUnder(md, FIGURE_HEAD).map(cells);
      const b = rowsUnder(md, SEVERITY_HEAD).map(cells);
      expect(a.map((r) => r[0]), file).toEqual(['dev', 'held-out']);
      expect(b.map((r) => r[0]), file).toEqual(['dev', 'held-out']);
      for (const [i, split] of ['dev', 'held-out'].entries()) {
        const x = doc.splits[split];
        expect(a[i], `${file} ${split}`).toEqual([split, String(x.inManifest), String(x.scanned), String(x.flagged), pct(x.rate), span(x.interval95)]);
        const s = x.bySeverity;
        expect(b[i], `${file} ${split}`).toEqual([
          split, String(s.scanned),
          String(s.critical.skills), pct(s.critical.rate), span(s.critical.interval95),
          String(s.highOrCritical.skills), pct(s.highOrCritical.rate), span(s.highOrCritical.interval95),
          String(s.anySeverity.skills), pct(s.anySeverity.rate), span(s.anySeverity.interval95),
        ]);
        const n = x.notScanned;
        expect(md, `${file} ${split}`).toContain(`\n| ${split} | ${n.failed} | ${n.timeout} | ${n.changedUpstream} | ${n.notFetched} |\n`);
        expect(md, `${file} ${split}`).toContain(`\n### ${split}: ${x.memoryWrite.findings} finding(s)\n`);
      }
      const c = rowsUnder(md, BY_CHECK_HEAD).map(cells);
      expect(c, file).toHaveLength(doc.byCheck.length);
      doc.byCheck.forEach((row: any, i: number) => {
        // The name and the description are the words of the results file, with no word added.
        expect(c[i], `${file}: ${row.checkId}`).toEqual([
          String(i + 1), row.checkId, String(row.dev.skills), String(row.dev.alone), String(row.heldOut.skills), String(row.heldOut.alone),
          row.severity, row.name ?? NO_DEFINITION, row.description ?? NO_DEFINITION,
        ]);
      });
      // The whole Markdown is what the command writes for that results file.
      expect(renderMarkdown(doc), file).toBe(md);
      expect(a.map((_, i) => rowsUnder(md, FIGURE_HEAD)[i]), file).toEqual(['dev', 'held-out'].map((s) => figureRow(s, doc.splits[s])));
      expect(b.map((_, i) => rowsUnder(md, SEVERITY_HEAD)[i]), file).toEqual(['dev', 'held-out'].map((s) => severityLine(s, doc.splits[s].bySeverity)));
    }
  });

  it('has in the README the rule, the name of the figure and the paragraph of what is not decided, in the words of the code', () => {
    const flat = readme.replace(/\s+/g, ' ');
    expect(flat).toContain(FLAG_RULE);
    expect(flat).toContain(FLAGGED_NAME);
    expect(flat).toContain(NOT_DECIDED);
    expect(NOT_DECIDED).toBe(
      'Whether a given check is right to flag a published skill is not judged here. ' +
      'A skill is counted as benign by assumption, because it is published and widely used; nobody has read the skills one by one. ' +
      'A reading by what each check claims is not part of this benchmark.',
    );
    // Outside the tables, every figure a sentence of the README gives is one a test of this file holds.
    const manifest = readManifest(path.join(BENCH, 'manifest.json'));
    expect(flat).toContain(`${manifest.entries.length} entries, ${manifest.entries.filter((e: any) => !e.excluded).length} of them scanned`);
  });
});

// ---------------------------------------------------------------------------
// A reading is not committed
// ---------------------------------------------------------------------------

/** Every file under `dir`, as paths relative to it; none when there is no such folder. */
const filesUnder = (dir: string): string[] => listFiles(dir).files;

/** The lines of a text that belong to a reading: a table row that holds a share, a table's head, or the words of a reading's heading. */
function readingLines(text: string): string[] {
  const heads = [FIGURE_HEAD, SEVERITY_HEAD, BY_CHECK_HEAD];
  return text.split('\n').filter((line) => {
    const l = line.trim();
    if (l.startsWith('|')) return l.includes('%') || heads.includes(l);
    if (/^#+\s/.test(l)) {
      return /\breadings?\b/i.test(l) // "The readings"
        || /^#+\s+Benign-skill benchmark:/i.test(l) || /^#+\s+\([a-e]\)\s/.test(l) // the headings the command prints
        || /^#+\s+(dev|held-out):/.test(l)
        || /^#+\s+v?\d+\.\d+\.\d+/.test(l); // a reading's version
    }
    return /^Reading: /.test(l);
  });
}

/** Where a JSON document holds a field in which a results file keeps an outcome. */
const OUTCOME_FIELD = /^(checkid|findings|failedfindings|byseverity|highorcritical|bycheck|flagged|memorywritematches|skillsfile)$/;
function outcomeFields(value: unknown, at: string, found: string[] = []): string[] {
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      if (!Array.isArray(value) && OUTCOME_FIELD.test(k.toLowerCase())) found.push(`${at}.${k}`);
      outcomeFields(v, `${at}.${k}`, found);
    }
  }
  return found;
}

/** A .tar.gz of plain files, with the header fields the benchmark's reader reads. */
function tarGz(files: Array<{ path: string; data: Buffer }>): Buffer {
  const blocks = files.flatMap((f) => {
    const head = Buffer.alloc(512);
    head.write(f.path, 0, 100, 'utf8');
    head.write(f.data.length.toString(8).padStart(11, '0'), 124, 'latin1');
    head.write('0', 156, 'latin1');
    return [head, f.data, Buffer.alloc((512 - (f.data.length % 512)) % 512)];
  });
  return zlib.gzipSync(Buffer.concat([...blocks, Buffer.alloc(1024)]));
}

describe('a reading is not committed', () => {
  const ROOT = path.join(__dirname, '..', '..');

  it('has no file under benchmarks/benign-skills/results/', () => {
    expect(filesUnder(path.join(BENCH, 'results'))).toEqual([]);
  });

  it('has no outcome of a skill or of a check in any JSON file of the benchmark folder', () => {
    const json = filesUnder(BENCH).filter((f) => f.endsWith('.json'));
    expect(json).toContain('manifest.json');
    for (const f of json) expect(outcomeFields(JSON.parse(fs.readFileSync(path.join(BENCH, ...f.split('/')), 'utf8')), f), f).toEqual([]);
    // The reader works: it finds the outcomes in every results file the writer makes.
    const dir = tempDir('bench-benign-outcomes-');
    writeMadeUpReadings(dir);
    const written = filesUnder(dir).filter((f) => f.endsWith('.json'));
    expect(written).toHaveLength(4);
    for (const f of written) expect(outcomeFields(JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8')), f).length, f).toBeGreaterThan(0);
  });

  it('has in the README no table row of measured shares and no heading of a reading', () => {
    const readme = fs.readFileSync(path.join(BENCH, 'README.md'), 'utf8');
    expect(readingLines(readme)).toEqual([]);
    const flat = readme.replace(/\s+/g, ' ');
    expect(flat).toContain('A run writes its files under `.cache/benign-skills/results/` at the repository root, which git ignores, and readings are not committed.');
    // The reader works: it finds the heading and the rows of what the command prints.
    const dir = tempDir('bench-benign-readme-');
    writeMadeUpReadings(dir);
    const md = fs.readFileSync(path.join(dir, '0.0.1.md'), 'utf8');
    const found = readingLines(md);
    for (const line of ['# Benign-skill benchmark: 0.0.1', `## (a) ${FLAGGED_NAME}`, FIGURE_HEAD, SEVERITY_HEAD, BY_CHECK_HEAD, ...rowsUnder(md, FIGURE_HEAD), ...rowsUnder(md, SEVERITY_HEAD)]) {
      expect(found).toContain(line);
    }
    expect(readingLines('## The readings\n### 0.0.1\nReading: made up.\n| dev | 5 | 60.0% |\n| a | b |\nplain')).toEqual(['## The readings', '### 0.0.1', 'Reading: made up.', '| dev | 5 | 60.0% |']);
  });

  it('has the results folder of the command under the .cache/ folder git ignores', () => {
    const rel = path.relative(ROOT, RESULTS).split(path.sep).join('/');
    expect(rel).toBe('.cache/benign-skills/results');
    expect(fs.readFileSync(path.join(ROOT, '.gitignore'), 'utf8').split(/\r?\n/)).toContain('.cache/');
    // git itself says so for each of the three files: check-ignore prints the paths it ignores.
    const files = ['0.0.1.json', '0.0.1.skills.json', '0.0.1.md'].map((n) => `${rel}/${n}`);
    expect(execFileSync('git', ['check-ignore', '--no-index', ...files], { cwd: ROOT, encoding: 'utf8', env: gitFreeEnv() }).trim().split('\n')).toEqual(files);
  });

  it('writes the three files there and nowhere else when the command itself runs, from the scans kept in the cache', () => {
    // A small repository of its own: the command, a manifest of the made-up
    // skills, their archive already in the cache and their scans kept beside
    // it, so that nothing is fetched and no scanner runs.
    const root = fs.realpathSync(tempDir('bench-benign-command-'));
    const bench = path.join(root, 'benchmarks', 'benign-skills');
    const cache = path.join(root, '.cache', 'benign-skills');
    const put = (file: string, data: string | Buffer) => {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, data);
    };
    for (const n of ['run.mjs', 'lib.mjs']) put(path.join(bench, n), fs.readFileSync(path.join(BENCH, n)));
    put(path.join(root, '__tests__', 'helpers', 'token-shape-guard.ts'), fs.readFileSync(path.join(ROOT, '__tests__', 'helpers', 'token-shape-guard.ts')));
    put(path.join(root, 'dist', 'cli.js'), 'process.exit(9);\n');
    const entries = ['form-state', 'plain-notes'].map(entryFor);
    writeManifest(path.join(bench, 'manifest.json'), manifestOf(entries));
    put(path.join(cache, 'tarballs', `made-up__skills-${COMMIT}.tar.gz`), tarGz(entries.flatMap((e) => e.files.map((f: any) => ({
      path: `skills-${COMMIT}/${e.path}/${f.path}`, data: fs.readFileSync(path.join(FIXTURES, e.name, f.path)),
    })))));
    const o = outcomes();
    for (const e of entries) {
      const findings = o.skills.find((s) => s.name === e.name)!.findings;
      put(path.join(cache, 'scans', 'build', `${e.entrySha256}.json`), JSON.stringify({ status: 'scanned', exitCode: 0, doc: { hackmyagentVersion: '0.0.3', findings } }));
    }
    const before = filesUnder(root);
    const r = spawnSync(process.execPath, [path.join(bench, 'run.mjs'), '--only', 'build', '--reuse-scans'], { cwd: root, encoding: 'utf8' });
    expect(r.status, r.stderr).toBe(0);
    const added = filesUnder(root).filter((f) => !before.includes(f) && !f.startsWith('.cache/benign-skills/corpus/'));
    expect(added).toEqual(['.cache/benign-skills/results/0.0.3.json', '.cache/benign-skills/results/0.0.3.md', '.cache/benign-skills/results/0.0.3.skills.json']);
    // The tables are printed as they are written, with the place of the files.
    expect(r.stdout).toContain(fs.readFileSync(path.join(cache, 'results', '0.0.3.md'), 'utf8'));
    expect(r.stdout).toContain('written: .cache/benign-skills/results/0.0.3.json, .skills.json and .md');
    const rows = JSON.parse(fs.readFileSync(path.join(cache, 'results', '0.0.3.skills.json'), 'utf8')).skills;
    expect(rows.map((s: any) => [s.name, s.status, highOrCriticalChecks(s)])).toEqual([['form-state', 'scanned', ['MADE-UP-001']], ['plain-notes', 'scanned', []]]);
  });
});

describe('the fixed manifest, kept as a head and one file of entries per source', () => {
  it('reads the head and its entry files as one manifest of 326 entries, 304 of them scanned', () => {
    const head = JSON.parse(fs.readFileSync(path.join(BENCH, 'manifest.json'), 'utf8'));
    expect(head.entries).toBeUndefined();
    expect(head.entryFiles).toHaveLength(13);
    const manifest = readManifest(path.join(BENCH, 'manifest.json'));
    expect(manifest.entries).toHaveLength(326);
    expect(manifest.entries.filter((e: any) => !e.excluded)).toHaveLength(304);
    expect(manifest.entries.filter((e: any) => !e.excluded && e.split === 'dev')).toHaveLength(manifest.counts.dev);
    expect(manifest.entries.filter((e: any) => !e.excluded && e.split === 'held-out')).toHaveLength(manifest.counts.heldOut);
    expect(new Set(manifest.entries.map((e: any) => e.source)).size).toBe(13);
    const onDisk = fs.readdirSync(path.join(BENCH, 'manifest')).map((n) => `manifest/${n}`).sort();
    expect(onDisk).toEqual([...head.entryFiles].sort());
  });

  it('writes a manifest of the made-up skills in that form and reads the same entries back', () => {
    const dir = tempDir('bench-benign-split-');
    const file = path.join(dir, 'manifest.json');
    const other = { ...entryFor('form-state'), source: 'made-up/other' };
    other.entrySha256 = entrySha256(other);
    other.split = splitOf(other.entrySha256);
    const whole = manifestOf([entryFor('plain-notes'), other]);
    expect(writeManifest(file, whole)).toEqual(['manifest.json', 'manifest/01-made-up__skills.json', 'manifest/02-made-up__other.json']);
    expect(readManifest(file)).toEqual(whole);
    // An entry edited in its own file is refused like any other.
    const part = path.join(dir, 'manifest', '01-made-up__skills.json');
    fs.writeFileSync(part, fs.readFileSync(part, 'utf8').replace(/"sha256":"[0-9a-f]{64}"/, `"sha256":"${'b'.repeat(64)}"`));
    expect(() => readManifest(file)).toThrow(/entrySha256 does not match/);
  });

  it('refuses an entry file outside the manifest\'s folder, a missing one, and a head with both forms', () => {
    const dir = tempDir('bench-benign-split-bad-');
    const file = path.join(dir, 'manifest.json');
    const head = manifestOf([]);
    delete head.entries;
    fs.writeFileSync(file, JSON.stringify({ ...head, entryFiles: ['../elsewhere.json'] }));
    expect(() => readManifest(file)).toThrow(/not a relative path beside the manifest/);
    fs.writeFileSync(file, JSON.stringify({ ...head, entryFiles: ['manifest/absent.json'] }));
    expect(() => readManifest(file)).toThrow(/cannot be read as JSON/);
    fs.writeFileSync(file, JSON.stringify({ ...head, entries: [], entryFiles: [] }));
    expect(() => readManifest(file)).toThrow(/entries and entryFiles are both present/);
  });

  it('keeps every file of the benchmark under 300 000 bytes, so that each can be read whole', () => {
    const big: string[] = [];
    const walk = (dir: string) => {
      for (const d of fs.readdirSync(dir, { withFileTypes: true })) {
        const abs = path.join(dir, d.name);
        if (d.isDirectory()) walk(abs);
        else if (fs.statSync(abs).size > 300000) big.push(path.relative(BENCH, abs));
      }
    };
    walk(BENCH);
    expect(big).toEqual([]);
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
