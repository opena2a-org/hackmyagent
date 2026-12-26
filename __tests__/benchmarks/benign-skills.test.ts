/**
 * The benign-skill benchmark's own parts, on small made-up skills kept in
 * __tests__/benchmarks/fixtures/benign-skills: the manifest reader, the sha256
 * check, the split, the one rule that decides "flagged", the counts by
 * severity, the table by check with its "alone flags" count, and the rule for
 * names with the shape of a provider token. No scan runs here and nothing is
 * fetched: scan-outcomes.json beside the made-up skills holds made-up
 * findings.
 *
 * No reading is kept in the repository. The tests of the results files make
 * a results set of their own in a temporary folder, from the made-up skills
 * and their fixed scan outcomes, through the document builder and the writer
 * the command uses: every figure of a Markdown table is the one in the
 * results file beside it, the figures of a results file are the ones its
 * per-skill rows give, and no results file carries a side, a claim or an
 * exception for any check.
 *
 * The folder is held to the tool: the command's results folder is under the
 * ignored .cache/, no file stands under benchmarks/benign-skills/results/,
 * the README carries no table, heading or number of a run, and no manifest
 * entry carries an outcome of a scan.
 */
import { describe, it, expect, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tempDir, removeTempDirs } from '../helpers/temp-dir';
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
  resultDocument, writeResults, RESULTS_DIR,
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
// A results set made here from the made-up skills, and the README
// ---------------------------------------------------------------------------

/**
 * Two readings of the made-up scan outcomes, written into `dir` by the
 * document builder and the writer the command uses: one with the made-up
 * check list, one for a version that ships none. Returns what the writer
 * returned for each.
 */
function writeMadeUpResults(dir: string): Array<{ name: string; md: string; files: string[] }> {
  const o = outcomes();
  const source = 'made-up/skills';
  const scans = o.skills.map((s) => {
    const base = { source, path: `skills/${s.name}`, name: s.name, split: s.split, entrySha256: sha256(`made-up ${s.name}`) };
    return s.status === 'scanned'
      ? { ...base, status: s.status, exitCode: 0, ...findingsSummary(s.findings) }
      : { ...base, status: s.status, detail: `made-up ${s.status}` };
  });
  const manifest = {
    rule: { assumption: 'Made-up skills, counted as benign for the test.' },
    fetch: { day: '2026-01-01' },
    entries: [
      ...scans.map((r) => ({ source, name: r.name, path: r.path, split: r.split, entrySha256: r.entrySha256 })),
      { source, name: 'made-up-k', path: 'skills/made-up-k', excluded: 'made up: set aside before any scan' },
    ],
  };
  const formState = fs.readFileSync(path.join(FIXTURES, 'form-state', 'SKILL.md'), 'utf8');
  const memMatches = () => ({ dev: [{ source, path: 'skills/form-state', file: 'SKILL.md', ...memoryWriteMatch(formState) }], 'held-out': [] });
  const common = { ranOn: '2026-01-01T00:00:00.000Z', manifest, tokenShapedNamesLeftOut: 0, scans };
  return [
    writeResults(resultDocument({ ...common, reading: 'made-up outcomes, with a check list', scannerVersion: '0.0.0-made-up.1', memMatches: memMatches(), definitions: o.definitions }), dir),
    writeResults(resultDocument({ ...common, reading: 'made-up outcomes, without a check list', scannerVersion: '0.0.0+made up', memMatches: memMatches(), definitions: null }), dir),
  ];
}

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

describe('the results files', () => {
  // No reading is kept in the repository, so the set read here is one this
  // test makes: the made-up skills and their fixed scan outcomes, put through
  // the document builder and the writer the command uses, in a temporary folder.
  // Each reading is <version>.json with its per-skill rows beside it in <version>.skills.json: read as one document.
  const dir = tempDir('bench-benign-results-');
  const written = writeMadeUpResults(dir);
  const resultFiles = fs.readdirSync(dir).filter((n) => n.endsWith('.json') && !n.endsWith('.skills.json')).sort();
  const results = resultFiles.map((n) => {
    const doc = JSON.parse(fs.readFileSync(path.join(dir, n), 'utf8'));
    const rows = JSON.parse(fs.readFileSync(path.join(dir, doc.skillsFile), 'utf8'));
    const md = fs.readFileSync(path.join(dir, n.replace(/\.json$/, '.md')), 'utf8');
    return { file: n, doc, rows, md, skills: rows.skills as any[] };
  });
  const readme = fs.readFileSync(path.join(BENCH, 'README.md'), 'utf8');

  it('are two readings, each a results file, its per-skill rows and its Markdown, and nothing else', () => {
    expect(resultFiles).toEqual(['0.0.0+made_up.json', '0.0.0-made-up.1.json']);
    const want = resultFiles.flatMap((n) => [n, n.replace(/\.json$/, '.md'), n.replace(/\.json$/, '.skills.json')]).sort();
    expect(fs.readdirSync(dir).sort()).toEqual(want);
    // The writer names what it wrote, and wrote it in the folder it was given.
    expect(written.flatMap((w) => w.files).sort()).toEqual(want.map((n) => path.join(dir, n)));
    for (const { file, doc, rows } of results) {
      expect(doc.skillsFile, file).toBe(file.replace(/\.json$/, '.skills.json'));
      expect(rows.scannerVersion, file).toBe(doc.scannerVersion);
      expect(doc.manifest.tokenShapedNamesLeftOut, file).toBe(0);
      expect(doc.manifest, file).toMatchObject({ entries: 11, excludedBeforeAnyScan: 1, sources: 1 });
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
      // The made-up outcomes are fixed, so the figures are known here in advance.
      const count = (split: string) => [doc.splits[split].inManifest, doc.splits[split].scanned, doc.splits[split].flagged];
      expect([count('dev'), count('held-out')], file).toEqual([[6, 5, 3], [4, 3, 2]]);
      expect([doc.splits.dev.notScanned.timeout, doc.splits['held-out'].notScanned.failed], file).toEqual([1, 1]);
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
      // A reading has the words of its own version's check list where that list has the check, or for none and says so.
      const withWords = doc.byCheck.filter((r: any) => typeof r.name === 'string' && typeof r.description === 'string').length;
      const without = doc.byCheck.filter((r: any) => r.name === null && r.description === null).length;
      expect(withWords + without, file).toBe(doc.byCheck.length);
      if (/ships no check list/.test(doc.definitionsFrom)) expect(withWords, file).toBe(0);
      else expect(doc.definitionsFrom, file).toMatch(/^the name and the description of each check are those of CHECK_DEFINITIONS in dist\/hardening\/check-definitions\.js of this scanner version, which defines \d+ checks$/);
      const flagging = new Set(skills.flatMap((s) => Object.keys(s.highOrCritical ?? {})));
      expect(new Set(doc.byCheck.map((r: any) => r.checkId)), file).toEqual(flagging);
      const dev = doc.byCheck.map((r: any) => r.dev.skills);
      expect(dev, file).toEqual([...dev].sort((a, b) => b - a));
    }
    // One made-up reading has a check list and the other has none: both forms are read above.
    expect(results.map((r) => / ships no check list /.test(r.doc.definitionsFrom))).toEqual([true, false]);
    expect(results[1].doc.byCheck.map((r: any) => r.name)).toEqual(['Made-up check one', null, 'Made-up check two']);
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
      // Line for line, for the made-up outcomes.
      expect(rowsUnder(md, FIGURE_HEAD), file).toEqual([
        `| dev | 6 | 5 | 3 | 60.0% | ${span(wilson95(3, 5))} |`,
        `| held-out | 4 | 3 | 2 | 66.7% | ${span(wilson95(2, 3))} |`,
      ]);
      expect(md, file).toContain('\n### dev: 1 finding(s)\n');
      expect(md, file).toContain('| update | state | 1 | 1 | `update + state` (1) | `update the form state` (1) |');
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
// The repository holds the tool and no reading
// ---------------------------------------------------------------------------

/** Every file under `dir`, as paths relative to it; none when the folder does not exist. */
function filesUnder(dir: string, base = dir, found: string[] = []): string[] {
  if (!fs.existsSync(dir)) return found;
  for (const d of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, d.name);
    if (d.isDirectory()) filesUnder(abs, base, found);
    else found.push(path.relative(base, abs).split(path.sep).join('/'));
  }
  return found;
}

/** The lines of a Markdown text that belong to a reading: a table row with a measured share or a split's counts, and the words of a reading's heading. */
function readingLines(text: string): string[] {
  const heading = /^#{1,6}\s+(.*\breadings?\b.*|Benign-skill benchmark: .*|\([a-e]\) .*|(dev|held-out): \d+ finding\(s\)|v?\d+\.\d+\.\d+\S*)\s*$/i;
  return text.split('\n').filter((line) => {
    const l = line.trim();
    if (l.startsWith('|')) return l.includes('%') || /^\|\s*(dev|held-out)\s*\|/.test(l) || /^\|\s*\d+\s*\|/.test(l);
    return heading.test(l) || /^Reading: /.test(l) || /\bRun on \d{4}-\d{2}-\d{2}\b/.test(l);
  });
}

describe('the repository holds the tool and no reading', () => {
  const ROOT = path.join(__dirname, '..', '..');
  const readme = fs.readFileSync(path.join(BENCH, 'README.md'), 'utf8');

  it('has no file under a tracked benchmarks/benign-skills/results/', () => {
    expect(filesUnder(path.join(BENCH, 'results'))).toEqual([]);
    // Nor a reading under another name: every file of the folder is the README, a script, the manifest head or an entry file it names.
    const head = JSON.parse(fs.readFileSync(path.join(BENCH, 'manifest.json'), 'utf8'));
    const other = filesUnder(BENCH).filter((f) => f !== 'README.md' && f !== 'manifest.json' && !/^[a-z-]+\.mjs$/.test(f) && !head.entryFiles.includes(f));
    expect(other).toEqual([]);
    // The reader works: it finds a file at any depth, and none in a folder that is not there.
    const dir = tempDir('bench-benign-tracked-');
    expect(filesUnder(path.join(dir, 'results'))).toEqual([]);
    fs.mkdirSync(path.join(dir, 'results', 'deeper'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'results', 'deeper', '0.0.0.skills.json'), '{}');
    expect(filesUnder(path.join(dir, 'results'))).toEqual(['deeper/0.0.0.skills.json']);
  });

  it('writes a run\'s files under the ignored .cache/, outside every tracked folder', () => {
    expect(RESULTS_DIR).toBe(path.join(ROOT, '.cache', 'benign-skills', 'results'));
    expect(path.relative(BENCH, RESULTS_DIR).startsWith('..')).toBe(true);
    const ignore = fs.readFileSync(path.join(ROOT, '.gitignore'), 'utf8').split('\n').map((l) => l.trim());
    expect(ignore).toContain('.cache/');
    expect(ignore.filter((l) => l.startsWith('!') && l.includes('.cache'))).toEqual([]);
    // The command writes a reading in one place: the one call of the writer, with that folder.
    const run = fs.readFileSync(path.join(BENCH, 'run.mjs'), 'utf8');
    expect(run.match(/writeResults\(/g)).toHaveLength(2);
    expect(run).toContain('writeResults(result, RESULTS_DIR)');
    expect(run).toContain("export const RESULTS_DIR = path.join(CACHE, 'results');");
    expect(run).toContain("const CACHE = path.join(ROOT, '.cache', 'benign-skills');");
  });

  it('has in the README no table of a run, no heading of a reading and no number of one', () => {
    expect(readingLines(readme)).toEqual([]);
    expect(readme.split('\n').filter((l) => l.trim().startsWith('|'))).toEqual([]);
    // Every number of the README is a fact of the manifest or of the tool, not an outcome of a run.
    const manifest = readManifest(path.join(BENCH, 'manifest.json'));
    const allowed = new Set([
      String(manifest.entries.length), String(manifest.entries.filter((e: any) => !e.excluded).length),
      String(leaveOutTokenShapedNames(manifest.entries, TOKEN_SHAPE_PATTERN_SOURCE).leftOut),
      '95', '300', '000', '0.33.2',
    ]);
    const numbers = readme.replace(/sha256|SKILL-MEM-001|OPENA2A_TELEMETRY/g, '').match(/\d+(\.\d+)*/g) ?? [];
    expect(numbers.filter((n) => !allowed.has(n))).toEqual([]);
    // It says where a run writes its files and that they are not committed.
    const flat = readme.replace(/\s+/g, ' ');
    expect(flat).toContain('under `.cache/benign-skills/results/` at the repository root, which git ignores: what a run measured is not committed');
    // The reader works: it finds the rows and the headings of a reading, here one made from the made-up skills.
    const dir = tempDir('bench-benign-reading-lines-');
    const [{ md }] = writeMadeUpResults(dir);
    const found = readingLines(md);
    for (const line of [...rowsUnder(md, FIGURE_HEAD), ...rowsUnder(md, SEVERITY_HEAD), ...rowsUnder(md, BY_CHECK_HEAD)]) expect(found).toContain(line);
    for (const line of [FIGURE_HEAD, SEVERITY_HEAD, `## (a) ${FLAGGED_NAME}`, '## (b) By severity', '## (c) By check', '## (e) Skills not scanned', '### dev: 1 finding(s)']) expect(found).toContain(line);
    expect(found.some((l) => l.startsWith('# Benign-skill benchmark: '))).toBe(true);
    expect(found.some((l) => l.startsWith('Reading: '))).toBe(true);
    expect(readingLines('## The readings\n\n### 0.0.0+dev.abcdef12\n\n| held-out | 4 | 3 | 2 |\n')).toEqual(['## The readings', '### 0.0.0+dev.abcdef12', '| held-out | 4 | 3 | 2 |']);
  });

  it('has in the fixed manifest no entry that carries an outcome of a scan', () => {
    const manifest = readManifest(path.join(BENCH, 'manifest.json'));
    const fields = ['source', 'name', 'path', 'version', 'url', 'license', 'rankingCount', 'rankingCountIs', 'files', 'entrySha256', 'split', 'excluded'];
    const more = new Set<string>();
    for (const e of manifest.entries) {
      for (const k of Object.keys(e)) if (!fields.includes(k)) more.add(k);
      for (const f of e.files) for (const k of Object.keys(f)) if (k !== 'path' && k !== 'sha256') more.add(`files.${k}`);
    }
    expect([...more]).toEqual([]);
    // A reason an entry is set aside is written before any scan: it names no check.
    const checkId = /\b[A-Z][A-Z0-9]*(-[A-Z][A-Z0-9]*)*-\d{3}\b/;
    expect(manifest.entries.filter((e: any) => e.excluded && checkId.test(e.excluded)).map((e: any) => e.entrySha256)).toEqual([]);
    expect(checkId.test('SKILL-MEM-001') && checkId.test('AST-PROMPT-003') && !checkId.test('over the size cap (5418 files)')).toBe(true);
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
