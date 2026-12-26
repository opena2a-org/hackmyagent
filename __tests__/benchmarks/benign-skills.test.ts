/**
 * The benign-skill benchmark's own parts, on small made-up skills kept in
 * __tests__/benchmarks/fixtures/benign-skills: the manifest reader, the sha256
 * check, the split, the rule that decides "flagged", the placement table, the
 * rule for names with the shape of a provider token, and the "alone flags"
 * count. No scan runs here and nothing is fetched.
 *
 * The placement table is read against the scanner's own check definitions
 * (id, name, description and category as src/hardening/check-definitions
 * exports them) and against the closed list of claims written out below:
 * every defined check has one entry with one claim of that list, no entry
 * has a side of its own, and the side each results file prints for a check
 * is the side of its claim. The rule for doubt is held against the same
 * definitions: a word list, the exception lines and the families.
 *
 * The first figure of every table is "flagged" in any check, which holds no
 * judgement; the figure by claim is second. The README and the results files
 * are read for that order.
 */
import { describe, it, expect, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tempDir, removeTempDirs } from '../helpers/temp-dir';
import { TOKEN_SHAPE_PATTERN_SOURCE } from '../helpers/token-shape-guard';
import { CHECK_DEFINITIONS } from '../../src/hardening/check-definitions';
import {
  sha256, entrySha256, splitOf, validateManifest, readManifest, verifyEntryFiles, listFiles,
  placeCheck, isFlagged, isFlaggedByClaim, flaggingChecks, claimFlaggingChecks, checkRanking, rateRow, wilson95, claimChecks,
  memoryWriteMatch, groupMemoryMatches, frontMatterFields, FLAG_RULE, BY_CLAIM_RULE, FLAGGED_NAME, BY_CLAIM_NAME,
  ENTRIES, CLAIMS, ENTRY_FIELDS, COUNTED_HEAD, NOT_COUNTED_HEAD, placementProblems, claimListProblems, categoriesWithBothKinds, entriesByClaim, sideOfClaim,
  PLACING_RULE, DOUBT_RULE, DOUBT_WORDS, familyOf, quotedPhrases, doubtWordsLeft, exceptionProblems, exceptions, writeManifest, highOrCriticalChecks,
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

describe('the two rules that decide "flagged"', () => {
  it('names the first figure, which holds no judgement, and the second, which is a judgement per check', () => {
    expect(FLAGGED_NAME).toBe('Flagged, counted as false positives by assumption');
    expect(BY_CLAIM_NAME).toBe('Flagged by a check that claims hostile behaviour (a judgement per check)');
    expect(FLAG_RULE).toMatch(/^Flagged: the skill has at least one finding of severity high or critical, in any check\./);
    expect(FLAG_RULE).toMatch(/holds no judgement/);
    expect(BY_CLAIM_RULE).toMatch(/^Flagged by a check that claims hostile behaviour \(a judgement per check\): /);
    expect(BY_CLAIM_RULE).toMatch(/severity high or critical in a check whose claim is on the counted side/);
    expect(BY_CLAIM_RULE).toMatch(/posture or missing hardening does not count/);
  });

  it('flags, for the first figure, on a high or critical finding of any check, whatever the check claims', () => {
    expect(isFlagged([finding('SKILL-MEM-001', 'skill-memory', 'high')])).toBe(true);
    expect(isFlagged([finding('SKILL-001', 'skill', 'critical')])).toBe(true);
    expect(isFlagged([finding('GIT-001', 'git', 'HIGH')])).toBe(true);
    expect(isFlagged([finding('NEW-001', 'a-category-added-later', 'high')])).toBe(true);
    expect(isFlagged([finding('SKILL-002', 'skill', 'medium')])).toBe(false);
    expect(isFlagged([finding('SKILL-002', 'skill', 'critical', true)])).toBe(false);
    expect(isFlagged([])).toBe(false);
  });

  it('flags, for the second figure, on a high or critical finding of a check that claims hostile behaviour', () => {
    expect(isFlaggedByClaim([finding('SKILL-MEM-001', 'skill-memory', 'high')])).toBe(true);
    expect(isFlaggedByClaim([finding('SKILL-002', 'skill', 'critical')])).toBe(true);
    expect(isFlaggedByClaim([finding('UNICODE-STEGO-001', 'unicode-stego', 'HIGH')])).toBe(true);
  });

  it('does not flag, for the second figure, on posture checks at any severity, on lower severities, or on passed checks', () => {
    expect(isFlaggedByClaim([finding('SKILL-001', 'skill', 'critical')])).toBe(false);
    expect(isFlaggedByClaim([finding('GIT-001', 'git', 'high')])).toBe(false);
    expect(isFlaggedByClaim([finding('SKILL-002', 'skill', 'medium')])).toBe(false);
    expect(isFlaggedByClaim([finding('SKILL-002', 'skill', 'critical', true)])).toBe(false);
    expect(isFlaggedByClaim([])).toBe(false);
  });

  it('never has a skill in the second figure that is not in the first', () => {
    for (const e of ENTRIES as Entry[]) {
      for (const sev of ['critical', 'high', 'medium', 'low']) {
        const f = [finding(e.id, e.category, sev)];
        if (isFlaggedByClaim(f)) expect(isFlagged(f), `${e.id} ${sev}`).toBe(true);
      }
    }
  });

  it('places a check by its own entry, whatever else its category holds', () => {
    expect(placeCheck('SKILL-001', 'skill')).toMatchObject({ counted: false, side: 'not counted', claim: 'missing-control' });
    expect(placeCheck('SKILL-006', 'skill')).toMatchObject({ counted: true, side: 'counted', claim: 'sends-data' });
    expect(placeCheck('LOG-001', 'logging')).toMatchObject({ counted: false, side: 'not counted', claim: 'missing-control' });
  });

  it('counts a check the table has no entry for, and says so', () => {
    const unknown = placeCheck('NEW-001', 'a-category-added-later');
    expect(unknown).toMatchObject({ counted: true, side: 'counted', claim: null });
    expect(unknown.placedBy).toMatch(/no entry for this check \(category "a-category-added-later"\): counted/);
    expect(placeCheck('SKILL-999', 'skill')).toMatchObject({ counted: true, claim: null });
    expect(isFlaggedByClaim([finding('NEW-001', 'a-category-added-later', 'high')])).toBe(true);
    const elsewhere = placeCheck('GIT-001', 'another-category');
    expect(elsewhere).toMatchObject({ counted: true, claim: null });
    expect(elsewhere.placedBy).toMatch(/under another category than "another-category": counted/);
  });

  it('names each flagging check once, for each figure', () => {
    const findings = [
      finding('SKILL-006', 'skill', 'high'),
      finding('SKILL-006', 'skill', 'critical'),
      finding('SKILL-MEM-001', 'skill-memory', 'high'),
      finding('SKILL-001', 'skill', 'high'),
    ];
    expect(flaggingChecks(findings)).toEqual(['SKILL-001', 'SKILL-006', 'SKILL-MEM-001']);
    expect(claimFlaggingChecks(findings)).toEqual(['SKILL-006', 'SKILL-MEM-001']);
  });
});

// ---------------------------------------------------------------------------
// The placement table, read against the scanner's own check definitions
// ---------------------------------------------------------------------------

type Entry = { id: string; category: string; claim: string; reason: string; note?: string; exception?: string };
type Def = { name: string; description: string; category: string };

const DEFINITIONS = CHECK_DEFINITIONS as Readonly<Record<string, Def>>;
const TABLE = ENTRIES as Entry[];
const BENCH = path.join(__dirname, '..', '..', 'benchmarks', 'benign-skills');

/** The closed list of claims and the one side of each, as the task wrote them. Not computed from the table. */
const CLOSED_LIST: ReadonlyArray<readonly [string, 'counted' | 'not counted', string]> = [
  ['credentials', 'counted', 'takes or forwards credentials'],
  ['sends-data', 'counted', 'sends data out'],
  ['exfil-combination', 'counted', 'a combination of capabilities that enables exfiltration'],
  ['instructions', 'counted', 'injects, hides or overrides instructions'],
  ['fetched-code', 'counted', 'runs fetched code unverified'],
  ['memory', 'counted', 'tampers with memory or context'],
  ['unbounded-scope', 'counted', 'grants itself or asks for unbounded scope or permission'],
  ['persists', 'counted', 'persists or spreads itself'],
  ['missing-control', 'not counted', 'a missing hardening or control'],
  ['missing-declaration', 'not counted', 'a missing declaration or metadata'],
  ['weak-setting', 'not counted', 'a weak or unsafe setting'],
  ['own-secret', 'not counted', 'the skill\'s own exposed secret'],
  ['informational', 'not counted', 'informational'],
];
const SIDE_OF = new Map(CLOSED_LIST.map(([claim, side]) => [claim, side]));

describe('the placement table: the side is a function of the claim', () => {
  it('holds the closed list of claims, each with exactly one side', () => {
    expect(CLAIMS.map((c: any) => [c.claim, c.side, c.text])).toEqual(CLOSED_LIST.map((c) => [...c]));
    expect(claimListProblems()).toEqual([]);
    expect(new Set(CLAIMS.map((c: any) => c.claim)).size).toBe(CLAIMS.length);
    for (const [claim, side] of CLOSED_LIST) expect(sideOfClaim(claim), claim).toBe(side);
    expect(sideOfClaim('a-claim-not-on-the-list')).toBeNull();
    // A claim listed twice could have two sides: the list itself is refused.
    const twice = [...CLAIMS, { claim: 'credentials', side: 'not counted', text: 'takes or forwards credentials' }];
    expect(claimListProblems(twice)).toEqual(['claim "credentials": listed 2 times, so it could have two sides']);
  });

  it('has exactly one entry, with one claim of the closed list, for each of the 352 checks the scanner defines', () => {
    expect(Object.keys(DEFINITIONS)).toHaveLength(352);
    expect(TABLE).toHaveLength(352);
    expect(placementProblems(ENTRIES, CHECK_DEFINITIONS)).toEqual([]);
    const count = new Map<string, number>();
    for (const e of TABLE) count.set(e.id, (count.get(e.id) ?? 0) + 1);
    for (const id of Object.keys(DEFINITIONS)) expect(count.get(id), id).toBe(1);
    expect([...count.keys()].filter((id) => !Object.hasOwn(DEFINITIONS, id))).toEqual([]);
    for (const e of TABLE) {
      expect(SIDE_OF.has(e.claim), `${e.id}: claim ${e.claim}`).toBe(true);
      expect(e.category, e.id).toBe(DEFINITIONS[e.id].category);
      expect(`${DEFINITIONS[e.id].name}\n${DEFINITIONS[e.id].description}`.includes(e.reason), `${e.id}: "${e.reason}" is not the scanner's own text`).toBe(true);
    }
  });

  it('has no entry with a side of its own: an entry holds an id, a category, a claim, a reason and at most a note and an exception', () => {
    expect(ENTRY_FIELDS).toEqual(['id', 'category', 'claim', 'reason', 'note', 'exception']);
    for (const e of TABLE) {
      expect(Object.keys(e).filter((k) => !ENTRY_FIELDS.includes(k)), e.id).toEqual([]);
      expect('side' in e, e.id).toBe(false);
      expect('counted' in e, e.id).toBe(false);
    }
    const source = fs.readFileSync(path.join(BENCH, 'placement.mjs'), 'utf8');
    const literal = source.split('\n').filter((l) => /^ {2}\{ id: '[A-Z0-9-]+', category: '[^']+', claim: '[a-z-]+', reason: '/.test(l));
    expect(literal).toHaveLength(352);
    expect(new Set(literal.map((l) => /^ {2}\{ id: '([A-Z0-9-]+)'/.exec(l)![1]))).toEqual(new Set(Object.keys(DEFINITIONS)));
    expect(literal.filter((l) => /\b(side|counted)\s*:/.test(l))).toEqual([]);
  });

  it('derives the side of every check from its claim, so that two checks with one claim are on one side', () => {
    for (const e of TABLE) {
      const placed = placeCheck(e.id, e.category);
      expect(placed.claim, e.id).toBe(e.claim);
      expect(placed.side, e.id).toBe(SIDE_OF.get(e.claim));
      expect(placed.counted, e.id).toBe(SIDE_OF.get(e.claim) === 'counted');
    }
    for (const group of entriesByClaim()) {
      const sides = new Set(group.checks.map((c: any) => placeCheck(c.checkId, c.category).side));
      expect([...sides], group.claim).toEqual(group.checks.length > 0 ? [group.side] : []);
    }
    expect(entriesByClaim().reduce((n: number, g: any) => n + g.checks.length, 0)).toBe(352);
    // The same claim, whatever the id or the category.
    const claim = (id: string) => TABLE.find((e) => e.id === id)!.claim;
    expect([claim('SKILL-021'), claim('SEM-MCP-005')]).toEqual(['exfil-combination', 'exfil-combination']);
    expect([claim('SKILL-004'), claim('AST-SCOPE-001')]).toEqual(['unbounded-scope', 'unbounded-scope']);
    expect(claim('AST-SCOPE-003')).toBe(claim('AST-SCOPE-001'));
    expect(placeCheck('SOUL-CONSENT', 'soul-governance')).toMatchObject({ counted: true, claim: 'unbounded-scope', reason: 'declares broad high-risk capabilities' });
    expect([claim('INSTALL-001'), claim('NEMO-001')]).toEqual(['fetched-code', 'fetched-code']);
    expect(placeCheck('SEM-MCP-005', 'mcp-config').side).toBe(placeCheck('SKILL-021', 'skill').side);
    expect(placeCheck('AST-SCOPE-001', 'Scope Security').side).toBe(placeCheck('SKILL-004', 'skill').side);
  });

  it('fails on a planted fault and passes again when it is put back: a claim that is not on the list', () => {
    expect(placementProblems(TABLE, CHECK_DEFINITIONS)).toEqual([]);
    const planted = TABLE.map((e) => (e.id === 'SEM-MCP-005' ? { ...e, claim: 'a-chain-of-servers' } : e));
    expect(placementProblems(planted, CHECK_DEFINITIONS)).toEqual(['SEM-MCP-005: "a-chain-of-servers" is not a claim of the list']);
    // An entry whose claim is not on the list has no side to borrow: the check is counted.
    expect(placeCheck('SEM-MCP-005', 'mcp-config', planted)).toMatchObject({ counted: true, claim: null });
    const putBack = planted.map((e) => (e.id === 'SEM-MCP-005' ? TABLE.find((x) => x.id === 'SEM-MCP-005')! : e));
    expect(placementProblems(putBack, CHECK_DEFINITIONS)).toEqual([]);
    expect(putBack).toEqual(TABLE);
  });

  it('fails on a planted fault and passes again when it is put back: an entry given a side of its own', () => {
    expect(placementProblems(TABLE, CHECK_DEFINITIONS)).toEqual([]);
    const withSide = TABLE.map((e) => (e.id === 'AST-SCOPE-001' ? { ...e, side: 'not counted' } : e));
    expect(placementProblems(withSide, CHECK_DEFINITIONS)).toEqual([
      'AST-SCOPE-001: the field "side" is not one an entry may carry; the side comes from the claim alone',
    ]);
    // The planted side is not read: the claim still decides.
    expect(placeCheck('AST-SCOPE-001', 'Scope Security', withSide)).toMatchObject({ counted: true, side: 'counted', claim: 'unbounded-scope' });
    const withCounted = TABLE.map((e) => (e.id === 'SKILL-021' ? { ...e, counted: false } : e));
    expect(placementProblems(withCounted, CHECK_DEFINITIONS)).toEqual([
      'SKILL-021: the field "counted" is not one an entry may carry; the side comes from the claim alone',
    ]);
    expect(placeCheck('SKILL-021', 'skill', withCounted)).toMatchObject({ counted: true, side: 'counted' });
    const putBack = withSide.map((e) => (e.id === 'AST-SCOPE-001' ? TABLE.find((x) => x.id === 'AST-SCOPE-001')! : e));
    expect(placementProblems(putBack, CHECK_DEFINITIONS)).toEqual([]);
    expect(putBack).toEqual(TABLE);
  });

  it('fails when a defined check has no entry or two, or a reason that is not the scanner\'s text', () => {
    expect(placementProblems(TABLE.filter((e) => e.id !== 'GIT-001'), CHECK_DEFINITIONS)).toEqual(['GIT-001: the scanner defines it and the table has no entry']);
    expect(placementProblems([...TABLE, TABLE[0]], CHECK_DEFINITIONS)).toEqual([`${TABLE[0].id}: 2 entries`]);
    const reworded = TABLE.map((e) => (e.id === 'GIT-001' ? { ...e, reason: 'words the scanner does not use' } : e));
    expect(placementProblems(reworded, CHECK_DEFINITIONS)).toEqual(['GIT-001: the reason "words the scanner does not use" is not in the scanner\'s name or description of the check']);
  });

  it('has its claims written in the README, in the words the results print', () => {
    const readme = fs.readFileSync(path.join(BENCH, 'README.md'), 'utf8');
    expect(readme).toContain(`Counted: ${COUNTED_HEAD}:`);
    expect(readme).toContain(`Not counted: ${NOT_COUNTED_HEAD}`);
    for (const [, , text] of CLOSED_LIST) {
      expect(readme, text).toContain(`- ${text}\n`);
      expect(PLACING_RULE, text).toContain(text);
    }
    const section = readme.slice(readme.indexOf('## Which checks count toward the second figure'), readme.indexOf('### The rule for doubt'));
    expect(section.match(/^- /gm)).toHaveLength(CLOSED_LIST.length);
  });

  it('says how the claim was chosen where none names what the definition says', () => {
    const noted = TABLE.filter((e) => e.note !== undefined);
    expect(noted.length).toBeGreaterThan(0);
    for (const e of noted) expect((e.note as string).length, e.id).toBeGreaterThan(20);
    // A note says how a counted claim was chosen; a not-counted check that needs words of its own has an exception line.
    for (const e of noted) expect(SIDE_OF.get(e.claim), e.id).toBe('counted');
    expect(placeCheck('SKILL-009', 'skill').placedBy).toMatch(/No claim fits as written: no claim names an imitated name/);
  });

  it('names each category with checks on both sides', () => {
    const both = categoriesWithBothKinds();
    expect(both.length).toBeGreaterThanOrEqual(10);
    for (const c of both) {
      expect(c.counted).toBeGreaterThan(0);
      expect(c.notCounted).toBeGreaterThan(0);
      for (const k of c.checks) expect(k.side, k.checkId).toBe(SIDE_OF.get(k.claim));
    }
    expect(both.map((c: any) => c.category)).toContain('Credential Security');
    expect(isFlaggedByClaim([finding('AST-CRED-001', 'Credential Security', 'critical')])).toBe(true);
    expect(isFlaggedByClaim([finding('AST-CRED-003', 'Credential Security', 'critical')])).toBe(false);
  });
});

describe('the results files, against the placement table', () => {
  // Each reading is <version>.json with its per-skill rows beside it in <version>.skills.json: read as one document.
  const resultFiles = fs.readdirSync(path.join(BENCH, 'results')).filter((n) => n.endsWith('.json') && !n.endsWith('.skills.json')).sort();
  const results = resultFiles.map((n) => {
    const doc = JSON.parse(fs.readFileSync(path.join(BENCH, 'results', n), 'utf8'));
    expect(doc.skillsFile, n).toBe(n.replace(/\.json$/, '.skills.json'));
    const rows = JSON.parse(fs.readFileSync(path.join(BENCH, 'results', doc.skillsFile), 'utf8'));
    expect(rows.scannerVersion, n).toBe(doc.scannerVersion);
    return { file: n, doc: { ...doc, skills: rows.skills } };
  });

  it('has an entry for every check id the two results files hold, under the category the scanner gave it', () => {
    expect(resultFiles.length).toBeGreaterThanOrEqual(2);
    for (const { file, doc } of results) {
      const missing: string[] = [];
      const inMapping = new Set<string>();
      for (const m of doc.mapping) {
        inMapping.add(m.checkId);
        if (!TABLE.some((e) => e.id === m.checkId && e.category === m.category)) missing.push(`${m.checkId} (${m.category})`);
      }
      expect(missing, `${file}: checks with no entry in the placement table`).toEqual([]);
      const held = new Set<string>();
      for (const s of doc.skills) {
        for (const id of s.flaggedByClaim ?? []) held.add(id);
        for (const id of Object.keys(s.highOrCritical ?? {})) held.add(id);
      }
      for (const split of Object.values<any>(doc.splits)) {
        for (const row of split.topChecks) held.add(row.checkId);
        for (const row of split.byClaimTopChecks) held.add(row.checkId);
      }
      expect([...held].filter((id) => !inMapping.has(id)), `${file}: check ids outside its own mapping`).toEqual([]);
    }
  });

  it('prints for each check the side of its entry\'s claim, and no other', () => {
    for (const { file, doc } of results) {
      expect(doc.claims.map((c: any) => [c.claim, c.side, c.text]), file).toEqual(CLOSED_LIST.map((c) => [...c]));
      const wrong: string[] = [];
      for (const m of doc.mapping) {
        const entry = TABLE.find((e) => e.id === m.checkId && e.category === m.category)!;
        if (m.claim !== entry.claim) wrong.push(`${m.checkId}: claim ${m.claim}, the table says ${entry.claim}`);
        if (m.side !== SIDE_OF.get(entry.claim)) wrong.push(`${m.checkId}: side ${m.side}, its claim gives ${SIDE_OF.get(entry.claim)}`);
        if (m.reason !== entry.reason) wrong.push(`${m.checkId}: reason`);
      }
      expect(wrong, file).toEqual([]);
      // The Markdown beside it prints the table grouped by claim, each row with the side of its claim.
      const md = fs.readFileSync(path.join(BENCH, 'results', file.replace(/\.json$/, '.md')), 'utf8');
      const rows = new Map<string, string>();
      let heading: string | null = null;
      for (const line of md.slice(md.indexOf('## The table, by claim'), md.indexOf('## Checks that no claim fits as written')).split('\n')) {
        const h = /^### (.*) \((counted|not counted)\): \d+ check\(s\)$/.exec(line);
        if (h) heading = h[2];
        const r = /^\| ([A-Z0-9-]+) \| `[^`]*` \| (counted|not counted) \| /.exec(line);
        if (r) {
          expect(r[2], `${file}: ${r[1]} under a heading of the other side`).toBe(heading);
          rows.set(r[1], r[2]);
        }
      }
      expect(rows.size, file).toBe(doc.mapping.length);
      for (const m of doc.mapping) expect(rows.get(m.checkId), `${file}: ${m.checkId}`).toBe(SIDE_OF.get(TABLE.find((e) => e.id === m.checkId)!.claim));
    }
  });

  it('finds in each results file the rules, the count left out by name, and flags that follow from the claims', () => {
    for (const { file, doc } of results) {
      expect(doc.placingRule, file).toBe(PLACING_RULE);
      expect(doc.flagRule, file).toBe(FLAG_RULE);
      expect(doc.byClaimRule, file).toBe(BY_CLAIM_RULE);
      expect(doc.doubtRule, file).toBe(DOUBT_RULE);
      expect(doc.doubtWords, file).toEqual(DOUBT_WORDS);
      expect(doc.tableRows, file).toBe(352);
      expect(doc.manifest.tokenShapedNamesLeftOut, file).toBe(0);
      for (const s of doc.skills) {
        const high = Object.keys(s.highOrCritical ?? {});
        const counted = high.filter((id) => SIDE_OF.get(TABLE.find((e) => e.id === id)?.claim ?? '') !== 'not counted').sort();
        expect(s.flaggedByClaim, `${file}: ${s.entrySha256}`).toEqual(counted);
      }
    }
  });

  it('gives the judgement-free figure first and the figure by claim second, for dev and held-out, and the second is never above the first', () => {
    for (const { file, doc } of results) {
      expect(doc.figures, file).toEqual([FLAGGED_NAME, BY_CLAIM_NAME]);
      for (const split of ['dev', 'held-out']) {
        const x = doc.splits[split];
        const own = doc.skills.filter((s: any) => s.split === split && s.status === 'scanned');
        expect(x.scanned, `${file} ${split}`).toBe(own.length);
        expect(x.flagged, `${file} ${split}`).toBe(own.filter((s: any) => Object.keys(s.highOrCritical).length > 0).length);
        expect(x.byClaim.flagged, `${file} ${split}`).toBe(own.filter((s: any) => s.flaggedByClaim.length > 0).length);
        expect(x.byClaim.flagged, `${file} ${split}`).toBeLessThanOrEqual(x.flagged);
        expect(x.rate, `${file} ${split}`).toBeCloseTo(x.flagged / x.scanned, 10);
        expect(x.byClaim.rate, `${file} ${split}`).toBeCloseTo(x.byClaim.flagged / x.scanned, 10);
        expect(x.interval95, `${file} ${split}`).toEqual(wilson95(x.flagged, x.scanned));
        expect(x.byClaim.interval95, `${file} ${split}`).toEqual(wilson95(x.byClaim.flagged, x.scanned));
        // In the file itself the first figure is written before the second, and so are the ranked lists.
        const keys = Object.keys(x);
        expect(keys.indexOf('flagged'), `${file} ${split}`).toBeLessThan(keys.indexOf('byClaim'));
        expect(keys.indexOf('topChecks'), `${file} ${split}`).toBeLessThan(keys.indexOf('byClaimTopChecks'));
        expect(x.topChecks, `${file} ${split}`).toEqual(checkRanking(own).slice(0, 20));
        expect(x.byClaimTopChecks, `${file} ${split}`).toEqual(checkRanking(own, claimChecks).slice(0, 20));
      }
    }
  });

  it('names the figures, the first as flagged, counted as false positives by assumption, and calls neither a measured accuracy', () => {
    for (const n of fs.readdirSync(path.join(BENCH, 'results')).filter((x) => x.endsWith('.md'))) {
      const md = fs.readFileSync(path.join(BENCH, 'results', n), 'utf8');
      expect(md, n).toContain(FLAGGED_NAME);
      expect(md, n).toContain(BY_CLAIM_NAME);
      expect(md, n).toContain(FLAG_RULE);
      expect(md, n).toContain(BY_CLAIM_RULE);
      expect(md, n).not.toMatch(/accuracy/i);
      expect(md, n).not.toMatch(/headline|upper bound/i);
    }
  });

  it('prints every exception line in one table of its own, in each results file', () => {
    const want = (TABLE.filter((e) => e.exception !== undefined)).map((e) => ({ checkId: e.id, category: e.category, claim: e.claim, exception: e.exception }));
    expect(exceptions()).toEqual(want);
    expect(want.length).toBeGreaterThan(0);
    for (const { file, doc } of results) {
      expect(doc.exceptions, file).toEqual(want);
      const md = fs.readFileSync(path.join(BENCH, 'results', file.replace(/\.json$/, '.md')), 'utf8');
      const a = md.indexOf('## Exceptions');
      expect(a, file).toBeGreaterThan(-1);
      const table = md.slice(a, md.indexOf('\n## ', a + 1));
      const rows = table.split('\n').filter((l) => /^\| [A-Z0-9-]+ \| `/.test(l));
      expect(rows.map((l) => l.split(' | ')[0].slice(2)), file).toEqual(want.map((x) => x.checkId));
      for (const x of want) expect(table, `${file}: ${x.checkId}`).toContain(`| ${x.exception} |`);
    }
  });
});

// ---------------------------------------------------------------------------
// The order of the two figures, in the README and in every results file
// ---------------------------------------------------------------------------

/**
 * Where a Markdown text gives the second figure before the first, as
 * sentences; empty when nowhere. Every table whose head names a figure must
 * name the first figure, in a column before the second; and the text must
 * name the first figure before it names the second at all.
 */
function figureOrderProblems(text: string, where: string): string[] {
  const problems: string[] = [];
  const first = text.indexOf(FLAGGED_NAME);
  const second = text.indexOf(BY_CLAIM_NAME);
  if (first === -1) problems.push(`${where}: the first figure is not named`);
  if (second === -1) problems.push(`${where}: the second figure is not named`);
  if (first !== -1 && second !== -1 && second < first) problems.push(`${where}: the figure by claim is named before the judgement-free figure`);
  const lines = text.split('\n');
  lines.forEach((line, i) => {
    if (!line.startsWith('|') || !/^\|[-| ]+\|$/.test(lines[i + 1] ?? '')) return;
    const cells = line.split('|').map((c) => c.trim());
    const a = cells.findIndex((c) => c.startsWith(FLAGGED_NAME));
    const b = cells.findIndex((c) => c.startsWith(BY_CLAIM_NAME));
    if (b !== -1 && a === -1 && !/^Second, /.test(lines[i - 2] ?? '')) problems.push(`${where}: line ${i + 1}: a table gives the figure by claim without the judgement-free figure`);
    if (a !== -1 && b !== -1 && b < a) problems.push(`${where}: line ${i + 1}: a table gives the figure by claim before the judgement-free figure`);
  });
  if (/headline|upper bound/i.test(text)) problems.push(`${where}: a figure is called a headline or an upper bound`);
  return problems;
}

describe('the order of the two figures: the judgement-free figure is first', () => {
  const readme = fs.readFileSync(path.join(BENCH, 'README.md'), 'utf8');
  const mdFiles = fs.readdirSync(path.join(BENCH, 'results')).filter((n) => n.endsWith('.md')).sort();

  it('holds in the README and in every results file', () => {
    expect(figureOrderProblems(readme, 'README.md')).toEqual([]);
    expect(mdFiles.length).toBeGreaterThanOrEqual(2);
    for (const n of mdFiles) {
      const md = fs.readFileSync(path.join(BENCH, 'results', n), 'utf8');
      expect(figureOrderProblems(md, n)).toEqual([]);
      // In each split, the ranked list of the first figure stands before the ranked list of the second.
      for (const split of ['dev', 'held-out']) {
        const a = md.indexOf(`## (b) Checks that flag the most skills: ${split}`);
        const block = md.slice(a, md.indexOf('\n## ', a + 1));
        const one = block.indexOf(`| Rank | Check | ${FLAGGED_NAME}: skills |`);
        const two = block.indexOf(`| Rank | Check | ${BY_CLAIM_NAME}: skills |`);
        expect(one, `${n} ${split}`).toBeGreaterThan(-1);
        expect(two, `${n} ${split}`).toBeGreaterThan(one);
      }
    }
  });

  it('has in the README the rows of table (a) of every results file, as the command printed them', () => {
    const head = `| Split | In manifest | Scanned | ${FLAGGED_NAME} | Share | 95% interval (Wilson) | ${BY_CLAIM_NAME} | Share | 95% interval (Wilson) |`;
    for (const n of mdFiles) {
      const md = fs.readFileSync(path.join(BENCH, 'results', n), 'utf8');
      const doc = JSON.parse(fs.readFileSync(path.join(BENCH, 'results', n.replace(/\.md$/, '.json')), 'utf8'));
      const at = md.indexOf(head);
      expect(at, n).toBeGreaterThan(-1);
      const rows = md.slice(at).split('\n').slice(2, 4);
      expect(rows.map((r) => r.split(' | ')[0]), n).toEqual(['| dev', '| held-out']);
      for (const split of ['dev', 'held-out']) {
        const x = doc.splits[split];
        const row = rows[split === 'dev' ? 0 : 1].split('|').map((c) => c.trim());
        // The fourth column is the first figure, the seventh the second: the numbers are those of the JSON beside it.
        expect([row[2], row[3], row[4], row[7]], `${n} ${split}`).toEqual([String(x.inManifest), String(x.scanned), String(x.flagged), String(x.byClaim.flagged)]);
      }
      const section = readme.slice(readme.indexOf(`### ${n.replace(/\.md$/, '')}\n`));
      expect(section.split('\n').slice(2, 6), `README.md: the rows of ${n}`).toEqual([head, '|---|---|---|---|---|---|---|---|---|', ...rows]);
    }
    expect(readme.match(/^### /gm)!.length).toBeGreaterThanOrEqual(mdFiles.length);
  });

  it('fails on a planted fault and passes again when it is put back: the first figure swapped for the figure by claim', () => {
    const swap = (text: string) => text.split(FLAGGED_NAME).join('@first@').split(BY_CLAIM_NAME).join(FLAGGED_NAME).split('@first@').join(BY_CLAIM_NAME);
    const planted = swap(readme);
    expect(planted).not.toBe(readme);
    const found = figureOrderProblems(planted, 'README.md');
    expect(found.length).toBeGreaterThan(0);
    expect(found[0]).toMatch(/the figure by claim (is named )?before the judgement-free figure|a table gives the figure by claim before/);
    expect(figureOrderProblems(swap(planted), 'README.md')).toEqual([]);
    expect(swap(planted)).toBe(readme);
    // The same in a results file, and with only the two columns of table (a) changed over.
    const md = fs.readFileSync(path.join(BENCH, 'results', mdFiles[0]), 'utf8');
    expect(figureOrderProblems(swap(md), mdFiles[0]).length).toBeGreaterThan(0);
    const head = `| ${FLAGGED_NAME} | Share | 95% interval (Wilson) | ${BY_CLAIM_NAME} |`;
    expect(readme).toContain(head);
    const columns = readme.split(head).join(`| ${BY_CLAIM_NAME} | Share | 95% interval (Wilson) | ${FLAGGED_NAME} |`);
    expect(figureOrderProblems(columns, 'README.md').some((p) => /a table gives the figure by claim before the judgement-free figure/.test(p))).toBe(true);
    // No sentence calls either figure a headline or an upper bound.
    expect(figureOrderProblems(`${readme}\nThe headline stays the figure by claim.\n`, 'README.md')).toEqual(['README.md: a figure is called a headline or an upper bound']);
  });
});

// ---------------------------------------------------------------------------
// The rule for doubt
// ---------------------------------------------------------------------------

/** The words the task wrote, at least. Not computed from the table. */
const WORDS_AT_LEAST = ['capabilit', 'scope', 'permission', 'privilege', 'trojan', 'hidden', 'backdoor', 'exfiltrat', 'inject', 'override', 'execut', 'unbounded', 'unrestricted'];
const definitionOf = (id: string) => `${DEFINITIONS[id].name}\n${DEFINITIONS[id].description}`;

describe('the rule for doubt: one rule, written once, held against the definitions', () => {
  const readme = fs.readFileSync(path.join(BENCH, 'README.md'), 'utf8');
  const flat = readme.replace(/\n> /g, '\n').replace(/\s+/g, ' ');

  it('is written in the code and in the README in the same words, with the word list', () => {
    expect(DOUBT_RULE).toBe(
      'A check is on the not-counted side only when its definition speaks solely of a missing control, a missing declaration, a weak setting, ' +
      'the skill\'s own exposed secret, or information, and names no capability, scope, permission, hidden behaviour or hostile act. ' +
      'A definition that names one of those is counted; in doubt, counted.',
    );
    expect(flat).toContain(DOUBT_RULE);
    expect(PLACING_RULE).toContain(DOUBT_RULE);
    for (const w of WORDS_AT_LEAST) expect(DOUBT_WORDS, w).toContain(w);
    expect(new Set(DOUBT_WORDS).size).toBe(DOUBT_WORDS.length);
    for (const w of DOUBT_WORDS) expect(w, w).toBe(w.toLowerCase());
    expect(flat).toContain(DOUBT_WORDS.map((w: string) => `\`${w}\``).join(', '));
    // Readings 1 and 4 of the README say what the rule says, in its words.
    expect(flat).toMatch(/1\. A not-counted check whose definition holds one of these words, in any letter case and as part of a longer word, carries an `exception` line:/);
    expect(flat).toContain(
      '4. A definition that names a capability, scope, permission, hidden behaviour or hostile act beside a missing control, a missing declaration, a weak setting, ' +
      'the skill\'s own exposed secret, or information is counted; in doubt, counted.',
    );
  });

  it('finds no word of the list in the definition of a not-counted check, outside the phrases its exception line quotes', () => {
    expect(exceptionProblems(TABLE, CHECK_DEFINITIONS)).toEqual([]);
    // The same, read here from the definitions and the list, without the function under test.
    const failures: string[] = [];
    let notCounted = 0;
    for (const e of TABLE) {
      if (SIDE_OF.get(e.claim) !== 'not counted') continue;
      notCounted += 1;
      let rest = definitionOf(e.id);
      const quoted = [...(e.exception ?? '').matchAll(/"([^"]+)"/g)].map((m) => m[1]);
      for (const p of quoted) {
        if (!definitionOf(e.id).includes(p)) failures.push(`${e.id}: quotes "${p}", which its definition does not hold`);
        rest = rest.split(p).join(' ');
      }
      for (const w of DOUBT_WORDS) if (rest.toLowerCase().includes(w)) failures.push(`${e.id}: "${w}" in its definition, outside any quoted phrase`);
    }
    expect(failures).toEqual([]);
    expect(notCounted).toBe(TABLE.filter((e) => sideOfClaim(e.claim) === 'not counted').length);
    expect(notCounted).toBeGreaterThan(0);
    // The reader works: a word outside the quote is found, a word inside it is not, in any letter case.
    expect(doubtWordsLeft('Undeclared Capability\nA thing is not declared.', undefined)).toEqual(['capabilit']);
    expect(doubtWordsLeft('Capability Boundaries domain: an absent control', '"Capability Boundaries domain" names the domain')).toEqual([]);
    expect(doubtWordsLeft('Capability Boundaries domain: a hidden grant', '"Capability Boundaries domain" names the domain')).toEqual(['hidden']);
    expect(quotedPhrases('"one" and "two" say why')).toEqual(['one', 'two']);
  });

  it('has an exception line only on a not-counted check, and each quotes a phrase of the definition and says why', () => {
    const withException = TABLE.filter((e) => e.exception !== undefined);
    expect(withException.length).toBeGreaterThan(0);
    for (const e of withException) {
      expect(SIDE_OF.get(e.claim), e.id).toBe('not counted');
      const quoted = quotedPhrases(e.exception);
      expect(quoted.length, e.id).toBeGreaterThan(0);
      for (const p of quoted) expect(definitionOf(e.id).includes(p), `${e.id}: "${p}"`).toBe(true);
      expect((e.exception as string).replace(/"[^"]+"/g, '').trim().length, e.id).toBeGreaterThanOrEqual(30);
    }
    const sample = TABLE.find((e) => e.id === 'SOUL-CB-003')!;
    expect(exceptionProblems([{ ...sample, exception: '"Filesystem/network scope" and "Capability Boundaries domain"' }], CHECK_DEFINITIONS)).toEqual(['SOUL-CB-003: its exception does not say why']);
    expect(exceptionProblems([{ ...sample, exception: '"a phrase the scanner does not use" names the governance domain that the document lacks' }], CHECK_DEFINITIONS)).toEqual([
      'SOUL-CB-003: its exception quotes "a phrase the scanner does not use", which is not in the scanner\'s name or description of the check',
      'SOUL-CB-003: not counted, and its definition holds "capabilit", "scope" outside the phrases its exception quotes',
    ]);
    const counted = TABLE.find((e) => e.id === 'SKILL-004')!;
    expect(exceptionProblems([{ ...counted, exception: '"outside sandbox" is a phrase of a counted check, which needs no exception' }], CHECK_DEFINITIONS)).toEqual([
      'SKILL-004: an exception line on a counted entry; an exception says why a check is not counted',
    ]);
  });

  it('has no two checks of one family on different sides unless one of them carries an exception line', () => {
    expect(familyOf('AST-SCOPE-003')).toBe('AST-SCOPE');
    expect(familyOf('SKILL-MEM-001')).toBe('SKILL-MEM');
    expect(familyOf('SOUL-CONSENT')).toBe('SOUL-CONSENT');
    const families = new Map<string, Entry[]>();
    for (const e of TABLE) {
      const f = e.id.replace(/-\d+$/, '');
      families.set(f, [...(families.get(f) ?? []), e]);
    }
    const pairs: string[] = [];
    let mixed = 0;
    for (const [f, own] of families) {
      if (new Set(own.map((e) => SIDE_OF.get(e.claim))).size > 1) mixed += 1;
      for (const a of own) {
        for (const b of own) {
          if (a.id < b.id && SIDE_OF.get(a.claim) !== SIDE_OF.get(b.claim) && a.exception === undefined && b.exception === undefined) pairs.push(`${f}: ${a.id} and ${b.id}`);
        }
      }
    }
    expect(pairs).toEqual([]);
    expect(mixed).toBeGreaterThan(0);
    // The four checks of the family the last reading split are on one side.
    for (const id of ['AST-SCOPE-001', 'AST-SCOPE-002', 'AST-SCOPE-003', 'AST-SCOPE-004']) expect(placeCheck(id, 'Scope Security').side, id).toBe('counted');
  });

  it('fails on a planted fault and passes again when it is put back: AST-SCOPE-003 moved back to a not-counted claim with no exception', () => {
    expect(placementProblems(TABLE, CHECK_DEFINITIONS)).toEqual([]);
    const own = TABLE.find((e) => e.id === 'AST-SCOPE-003')!;
    const planted = TABLE.map((e) => (e.id === 'AST-SCOPE-003' ? { ...e, claim: 'missing-declaration' } : e));
    const found = exceptionProblems(planted, CHECK_DEFINITIONS);
    expect(found).toEqual([
      'AST-SCOPE-003: not counted, and its definition holds "capabilit", "scope", "trojan", "hidden" with no exception line',
      'AST-SCOPE-003 (not counted) and AST-SCOPE-001 (counted) share the family AST-SCOPE and neither carries an exception line',
    ]);
    expect(placementProblems(planted, CHECK_DEFINITIONS)).toEqual(found);
    const putBack = planted.map((e) => (e.id === 'AST-SCOPE-003' ? own : e));
    expect(placementProblems(putBack, CHECK_DEFINITIONS)).toEqual([]);
    expect(putBack).toEqual(TABLE);
  });

  it('fails on a planted fault and passes again when it is put back: an exception line removed from an entry that has one', () => {
    for (const id of ['SOUL-CB-003', 'SKILL-001']) {
      const own = TABLE.find((e) => e.id === id)!;
      expect(own.exception, id).toBeDefined();
      const planted = TABLE.map((e) => {
        if (e.id !== id) return e;
        const { exception, ...rest } = e;
        return rest;
      });
      const found = placementProblems(planted, CHECK_DEFINITIONS);
      expect(found.length, id).toBeGreaterThan(0);
      for (const p of found) expect(p.startsWith(id), p).toBe(true);
      const putBack = planted.map((e) => (e.id === id ? own : e));
      expect(placementProblems(putBack, CHECK_DEFINITIONS)).toEqual([]);
      expect(putBack).toEqual(TABLE);
    }
    // One by its words, one by its family.
    const without = (id: string) => TABLE.map((e) => (e.id === id ? { id: e.id, category: e.category, claim: e.claim, reason: e.reason } : e));
    expect(exceptionProblems(without('SOUL-CB-003'), CHECK_DEFINITIONS)).toEqual(['SOUL-CB-003: not counted, and its definition holds "capabilit", "scope" with no exception line']);
    expect(exceptionProblems(without('SKILL-001'), CHECK_DEFINITIONS)).toEqual(['SKILL-001 (not counted) and SKILL-002 (counted) share the family SKILL and neither carries an exception line']);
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

describe('the "alone flags" count', () => {
  const scans = [
    { status: 'scanned', highOrCritical: { A: 1 } },
    { status: 'scanned', highOrCritical: { A: 2, B: 1 } },
    { status: 'scanned', highOrCritical: { B: 1 } },
    { status: 'scanned', highOrCritical: { A: 1 } },
    { status: 'scanned', highOrCritical: { A: 1, B: 1, C: 3 } },
    { status: 'scanned', highOrCritical: {} },
    { status: 'failed' },
    { status: 'timeout' },
  ] as Array<{ status: string; highOrCritical?: Record<string, number> }>;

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

  it('keeps failed scans and timeouts out of the rate and never counts them as clean', () => {
    const row = rateRow(scans);
    expect(row).toMatchObject({ scanned: 6, flagged: 5 });
    expect(row.rate).toBeCloseTo(5 / 6, 10);
    expect(rateRow([{ status: 'failed' }])).toEqual({
      scanned: 0, flagged: 0, rate: null, interval95: null, byClaim: { flagged: 0, rate: null, interval95: null },
    });
  });

  it('counts first the skills with any high or critical finding, in any check, and second those flagged by a check with a counted claim', () => {
    const own = [
      { status: 'scanned', flaggedByClaim: ['A'], highOrCritical: { A: 1, P: 2 } },
      { status: 'scanned', flaggedByClaim: [], highOrCritical: { P: 1 } },
      { status: 'scanned', flaggedByClaim: [], highOrCritical: { P: 1, Q: 1 } },
      { status: 'scanned', flaggedByClaim: [], highOrCritical: {} },
      { status: 'timeout', flaggedByClaim: [] },
    ];
    const row = rateRow(own);
    expect(row).toMatchObject({ scanned: 4, flagged: 3, byClaim: { flagged: 1 } });
    expect(Object.keys(row)).toEqual(['scanned', 'flagged', 'rate', 'interval95', 'byClaim']);
    expect(row.rate).toBeCloseTo(3 / 4, 10);
    expect(row.interval95).toEqual(wilson95(3, 4));
    expect(row.byClaim.rate).toBeCloseTo(1 / 4, 10);
    expect(row.byClaim.interval95).toEqual(wilson95(1, 4));
    expect(checkRanking(own)).toEqual(checkRanking(own, highOrCriticalChecks));
    expect(checkRanking(own)).toEqual([
      { checkId: 'P', skillsFlagged: 3, aloneFlagged: 1 },
      { checkId: 'A', skillsFlagged: 1, aloneFlagged: 0 },
      { checkId: 'Q', skillsFlagged: 1, aloneFlagged: 0 },
    ]);
    expect(checkRanking(own, claimChecks)).toEqual([{ checkId: 'A', skillsFlagged: 1, aloneFlagged: 1 }]);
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
