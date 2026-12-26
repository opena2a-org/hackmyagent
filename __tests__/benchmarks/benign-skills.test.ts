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
 * is the side of its claim.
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
  ENTRIES, CLAIMS, ENTRY_FIELDS, COUNTED_HEAD, NOT_COUNTED_HEAD, placementProblems, claimListProblems, categoriesWithBothKinds, entriesByClaim, sideOfClaim,
  PLACING_RULE, UPPER_BOUND_RULE, writeManifest, highOrCriticalChecks,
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
  it('is one sentence the results print, with the upper bound beside it', () => {
    expect(FLAG_RULE).toMatch(/severity high or critical/);
    expect(FLAG_RULE).toMatch(/posture or missing hardening do not count/);
    expect(UPPER_BOUND_RULE).toMatch(/at least one finding of severity high or critical fires in any check/);
    expect(UPPER_BOUND_RULE).toMatch(/A claim is a judgement made per check from its definition; the upper bound is what the figure would be with no judgement\./);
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
    expect(isFlagged([finding('NEW-001', 'a-category-added-later', 'high')])).toBe(true);
    const elsewhere = placeCheck('GIT-001', 'another-category');
    expect(elsewhere).toMatchObject({ counted: true, claim: null });
    expect(elsewhere.placedBy).toMatch(/under another category than "another-category": counted/);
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

type Entry = { id: string; category: string; claim: string; reason: string; note?: string };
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

  it('has no entry with a side of its own: an entry holds an id, a category, a claim, a reason and at most a note', () => {
    expect(ENTRY_FIELDS).toEqual(['id', 'category', 'claim', 'reason', 'note']);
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

  it('has its claims written in the README, in the words the results print, with the sentence on judgement', () => {
    const readme = fs.readFileSync(path.join(BENCH, 'README.md'), 'utf8');
    expect(readme).toContain(`Counted: ${COUNTED_HEAD}:`);
    expect(readme).toContain(`Not counted: ${NOT_COUNTED_HEAD}`);
    for (const [, , text] of CLOSED_LIST) {
      expect(readme, text).toContain(`- ${text}\n`);
      expect(PLACING_RULE, text).toContain(text);
    }
    const section = readme.slice(readme.indexOf('## Which checks count'), readme.indexOf('## The upper bound'));
    expect(section.match(/^- /gm)).toHaveLength(CLOSED_LIST.length);
    expect(readme.replace(/\s+/g, ' ')).toContain('A claim is a judgement made per check from its definition; the upper bound is what the figure would be with no judgement.');
  });

  it('says how the claim was chosen where none names what the definition says', () => {
    const noted = TABLE.filter((e) => e.note !== undefined);
    expect(noted.length).toBeGreaterThan(0);
    for (const e of noted) expect((e.note as string).length, e.id).toBeGreaterThan(20);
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
    expect(isFlagged([finding('AST-CRED-001', 'Credential Security', 'critical')])).toBe(true);
    expect(isFlagged([finding('AST-CRED-003', 'Credential Security', 'critical')])).toBe(false);
  });
});

describe('the results files, against the placement table', () => {
  const resultFiles = fs.readdirSync(path.join(BENCH, 'results')).filter((n) => n.endsWith('.json')).sort();
  const results = resultFiles.map((n) => ({ file: n, doc: JSON.parse(fs.readFileSync(path.join(BENCH, 'results', n), 'utf8')) }));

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
        for (const id of s.flaggedBy ?? []) held.add(id);
        for (const id of Object.keys(s.highOrCritical ?? {})) held.add(id);
      }
      for (const split of Object.values<any>(doc.splits)) {
        for (const row of split.topChecks) held.add(row.checkId);
        for (const row of split.upperBoundTopChecks) held.add(row.checkId);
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
      expect(doc.upperBoundRule, file).toBe(UPPER_BOUND_RULE);
      expect(doc.tableRows, file).toBe(352);
      expect(doc.manifest.tokenShapedNamesLeftOut, file).toBe(0);
      for (const s of doc.skills) {
        const high = Object.keys(s.highOrCritical ?? {});
        const counted = high.filter((id) => SIDE_OF.get(TABLE.find((e) => e.id === id)?.claim ?? '') !== 'not counted').sort();
        expect(s.flaggedBy, `${file}: ${s.entrySha256}`).toEqual(counted);
      }
    }
  });

  it('gives the upper bound beside the figure by claim, for dev and held-out, and it is never below it', () => {
    for (const { file, doc } of results) {
      for (const split of ['dev', 'held-out']) {
        const x = doc.splits[split];
        const own = doc.skills.filter((s: any) => s.split === split && s.status === 'scanned');
        expect(x.scanned, `${file} ${split}`).toBe(own.length);
        expect(x.flagged, `${file} ${split}`).toBe(own.filter((s: any) => s.flaggedBy.length > 0).length);
        expect(x.upperBound.flagged, `${file} ${split}`).toBe(own.filter((s: any) => Object.keys(s.highOrCritical).length > 0).length);
        expect(x.upperBound.flagged, `${file} ${split}`).toBeGreaterThanOrEqual(x.flagged);
        expect(x.upperBound.rate, `${file} ${split}`).toBeCloseTo(x.upperBound.flagged / x.scanned, 10);
        expect(x.upperBound.interval95, `${file} ${split}`).toEqual(wilson95(x.upperBound.flagged, x.scanned));
        expect(x.interval95, `${file} ${split}`).toEqual(wilson95(x.flagged, x.scanned));
      }
      const md = fs.readFileSync(path.join(BENCH, 'results', file.replace(/\.json$/, '.md')), 'utf8');
      expect(md, file).toContain('Upper bound: any high or critical finding, in any check');
      expect(md, file).toContain(UPPER_BOUND_RULE);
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
    expect(rateRow([{ status: 'failed', flaggedBy: [] }])).toEqual({
      scanned: 0, flagged: 0, rate: null, interval95: null, upperBound: { flagged: 0, rate: null, interval95: null },
    });
  });

  it('counts beside it the skills with any high or critical finding, in any check: the upper bound', () => {
    const own = [
      { status: 'scanned', flaggedBy: ['A'], highOrCritical: { A: 1, P: 2 } },
      { status: 'scanned', flaggedBy: [], highOrCritical: { P: 1 } },
      { status: 'scanned', flaggedBy: [], highOrCritical: { P: 1, Q: 1 } },
      { status: 'scanned', flaggedBy: [], highOrCritical: {} },
      { status: 'timeout', flaggedBy: [] },
    ];
    const row = rateRow(own);
    expect(row).toMatchObject({ scanned: 4, flagged: 1, upperBound: { flagged: 3 } });
    expect(row.upperBound.rate).toBeCloseTo(3 / 4, 10);
    expect(row.upperBound.interval95).toEqual(wilson95(3, 4));
    expect(checkRanking(own, highOrCriticalChecks)).toEqual([
      { checkId: 'P', skillsFlagged: 3, aloneFlagged: 1 },
      { checkId: 'A', skillsFlagged: 1, aloneFlagged: 0 },
      { checkId: 'Q', skillsFlagged: 1, aloneFlagged: 0 },
    ]);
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
