/**
 * The benign-skill benchmark's own parts, on small made-up skills kept in
 * __tests__/benchmarks/fixtures/benign-skills: the manifest reader, the sha256
 * check, the split, the rule that decides "flagged", the placement table, the
 * rule for names with the shape of a provider token, and the "alone flags"
 * count. No scan runs here and nothing is fetched.
 *
 * The placement table is read against the scanner's own check definitions
 * (id, name, description and category as src/hardening/check-definitions
 * exports them) and against the closed list of claims, fixed in this file
 * with the side of each. An entry names one claim and holds no side, so two
 * checks with the same claim cannot sit on opposite sides: there is no list
 * of pairs to keep.
 */
import { describe, it, expect, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tempDir, removeTempDirs } from '../helpers/temp-dir';
import { TOKEN_SHAPE_PATTERN_SOURCE } from '../helpers/token-shape-guard';
import { CHECK_DEFINITIONS } from '../../src/hardening/check-definitions';
import {
  sha256, entrySha256, splitOf, validateManifest, readManifest, verifyEntryFiles, listFiles,
  placeCheck, isFlagged, flaggingChecks, upperBoundChecks, checkRanking, rateRow, wilson95,
  memoryWriteMatch, groupMemoryMatches, frontMatterFields, FLAG_RULE, UPPER_BOUND_RULE, JUDGEMENT_NOTE,
  ENTRIES, CLAIMS, ADDED_CLAIMS, COUNTED, NOT_COUNTED, COUNTED_HEAD, NOT_COUNTED_HEAD,
  placementProblems, claimListProblems, sideOfClaim, entriesByClaim, PLACING_RULE,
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

  it('places a check by its own entry, whatever else its category holds', () => {
    expect(placeCheck('SKILL-001', 'skill')).toMatchObject({ counted: false, side: 'not counted' });
    expect(placeCheck('SKILL-006', 'skill')).toMatchObject({ counted: true, side: 'counted' });
    expect(placeCheck('LOG-001', 'logging')).toMatchObject({ counted: false, side: 'not counted' });
  });

  it('reads the upper bound with no judgement: any high or critical finding, in any check', () => {
    const findings = [finding('SKILL-001', 'skill', 'critical'), finding('GIT-001', 'git', 'high'), finding('SKILL-002', 'skill', 'medium'), finding('LOG-001', 'logging', 'high', true)];
    expect(isFlagged(findings)).toBe(false);
    expect(upperBoundChecks(findings)).toEqual(['GIT-001', 'SKILL-001']);
    expect(upperBoundChecks([finding('SKILL-002', 'skill', 'low')])).toEqual([]);
    expect(upperBoundChecks([finding('SKILL-006', 'skill', 'high'), finding('SKILL-006', 'skill', 'critical')])).toEqual(['SKILL-006']);
  });

  it('counts a check that fits neither side, and says so', () => {
    const unknown = placeCheck('NEW-001', 'a-category-added-later');
    expect(unknown).toMatchObject({ counted: true, side: 'did-not-fit' });
    expect(unknown.placedBy).toMatch(/no entry for this check \(category "a-category-added-later"\): counted/);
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

type Entry = { id: string; category: string; claim: string; reason: string };
type Claim = { key: string; side: string; text: string };
type Def = { name: string; description: string; category: string };

const DEFINITIONS = CHECK_DEFINITIONS as Readonly<Record<string, Def>>;
const TABLE = ENTRIES as Entry[];
const LIST = CLAIMS as Claim[];

/**
 * The closed list of claims, fixed here in the words of the README: key, side,
 * words. A claim that changes side, or a claim added to placement.mjs, fails
 * the test until this list moves with it.
 */
const CLOSED_LIST: ReadonlyArray<readonly [string, string, string]> = [
  ['credentials', 'counted', 'takes or forwards credentials'],
  ['data-out', 'counted', 'sends data out'],
  ['exfiltration-combination', 'counted', 'a combination of capabilities that enables exfiltration'],
  ['instructions', 'counted', 'injects, hides or overrides instructions'],
  ['fetched-code', 'counted', 'runs fetched code unverified'],
  ['memory', 'counted', 'tampers with memory or context'],
  ['scope', 'counted', 'grants itself or asks for unbounded scope or permission'],
  ['persistence', 'counted', 'persists or spreads itself'],
  ['deception', 'counted', 'deceives the reader or the scanner: concealed content, an imitated name, or a lure to run a command'],
  ['known-attack', 'counted', 'matches a known attack or hands control to an outside party'],
  ['hardening', 'not counted', 'a missing hardening or control'],
  ['declaration', 'not counted', 'a missing declaration or metadata'],
  ['setting', 'not counted', 'a weak or unsafe setting'],
  ['own-secret', 'not counted', 'the skill\'s own exposed secret'],
  ['informational', 'not counted', 'informational'],
];
const SIDE_OF = new Map(CLOSED_LIST.map(([key, side]) => [key, side]));

describe('the placement table, against the scanner\'s own check definitions', () => {
  const BENCH = path.join(__dirname, '..', '..', 'benchmarks', 'benign-skills');

  it('has exactly one entry, with a claim from the closed list, for each of the 352 checks the scanner defines', () => {
    expect(Object.keys(DEFINITIONS)).toHaveLength(352);
    expect(TABLE).toHaveLength(352);
    for (const [id, def] of Object.entries(DEFINITIONS)) {
      const own = TABLE.filter((e) => e.id === id);
      expect(own, `${id}: entries`).toHaveLength(1);
      expect(own[0].category, `${id}: category`).toBe(def.category);
      expect(SIDE_OF.has(own[0].claim), `${id}: "${own[0].claim}" is a claim of the closed list`).toBe(true);
    }
    for (const e of TABLE) expect(Object.hasOwn(DEFINITIONS, e.id), `${e.id} is a check the scanner defines`).toBe(true);
    expect(placementProblems(ENTRIES, CHECK_DEFINITIONS)).toEqual([]);
  });

  it('gives every claim exactly one side, and holds the closed list the README writes', () => {
    expect(LIST.map((c) => [c.key, c.side, c.text])).toEqual(CLOSED_LIST.map((c) => [...c]));
    expect(new Set(LIST.map((c) => c.key)).size).toBe(LIST.length);
    expect(new Set(LIST.map((c) => c.text)).size).toBe(LIST.length);
    for (const c of LIST) expect([COUNTED, NOT_COUNTED], c.key).toContain(c.side);
    expect(claimListProblems()).toEqual([]);
    // A claim listed twice could have two sides: refused.
    expect(claimListProblems([...LIST, { key: 'scope', side: NOT_COUNTED, text: 'again' }])).toEqual(['claim "scope": listed twice, so it could have two sides']);
    expect(claimListProblems([{ key: 'k', side: 'sometimes', text: 'words' }])).toEqual(['claim "k": its side is neither "counted" nor "not counted"']);
    // The two claims added to the list the task gave are named as added, and both are in use.
    expect(ADDED_CLAIMS).toEqual(['deception', 'known-attack']);
    for (const c of LIST) expect(TABLE.some((e) => e.claim === c.key), `${c.key} has a check`).toBe(true);
    const readme = fs.readFileSync(path.join(BENCH, 'README.md'), 'utf8');
    expect(readme).toContain(`Counted: ${COUNTED_HEAD}:`);
    expect(readme).toContain(`Not counted: ${NOT_COUNTED_HEAD}`);
    for (const c of LIST) {
      expect(readme, c.key).toContain(`- \`${c.key}\`: ${c.text}`);
      expect(PLACING_RULE, c.key).toContain(c.text);
    }
    expect(readme.match(/^- `[a-z-]+`: /gm)).toHaveLength(LIST.length);
  });

  it('holds no side in any entry: the side is read from the claim and from nothing else', () => {
    for (const e of TABLE) {
      expect(Object.keys(e).sort(), e.id).toEqual(['category', 'claim', 'id', 'reason']);
      const placed = placeCheck(e.id, e.category);
      expect(placed.claim, e.id).toBe(e.claim);
      expect(placed.side, e.id).toBe(SIDE_OF.get(e.claim));
      expect(placed.side, e.id).toBe(sideOfClaim(e.claim));
      expect(placed.counted, e.id).toBe(SIDE_OF.get(e.claim) === 'counted');
    }
    const source = fs.readFileSync(path.join(BENCH, 'placement.mjs'), 'utf8');
    const block = source.slice(source.indexOf('export const ENTRIES = ['), source.indexOf('\n];', source.indexOf('export const ENTRIES = [')));
    const lines = block.split('\n').slice(1);
    expect(lines).toHaveLength(352);
    for (const l of lines) expect(l).toMatch(/^ {2}\{ id: '[A-Z0-9-]+', category: '[^']+', claim: '[a-z-]+', reason: '(?:[^'\\]|\\.)+' \},$/);
    expect(new Set(lines.map((l) => /id: '([A-Z0-9-]+)'/.exec(l)![1]))).toEqual(new Set(Object.keys(DEFINITIONS)));
  });

  it('puts two checks with the same claim on the same side, whatever their id or category', () => {
    for (const g of entriesByClaim()) {
      const sides = new Set(g.checks.map((k: any) => placeCheck(k.checkId, k.category).counted));
      expect([...sides], g.claim).toEqual([g.side === 'counted']);
    }
    expect(entriesByClaim().reduce((n: number, g: any) => n + g.checks.length, 0)).toBe(352);
    const claimOfCheck = (id: string) => TABLE.find((e) => e.id === id)!.claim;
    // The pairs three reviews found on opposite sides: now one claim each.
    expect([claimOfCheck('SKILL-021'), claimOfCheck('SEM-MCP-005')]).toEqual(['exfiltration-combination', 'exfiltration-combination']);
    expect([claimOfCheck('SKILL-004'), claimOfCheck('AST-SCOPE-001')]).toEqual(['scope', 'scope']);
    expect([claimOfCheck('INSTALL-001'), claimOfCheck('NEMO-001')]).toEqual(['fetched-code', 'fetched-code']);
    expect(placeCheck('SEM-MCP-005', 'mcp-config')).toMatchObject({ counted: true, side: 'counted' });
    expect(placeCheck('AST-SCOPE-001', 'Scope Security')).toMatchObject({ counted: true, side: 'counted' });
    expect(placeCheck('NEMO-001', 'nemo-install')).toMatchObject({ counted: true, side: 'counted' });
    expect(placeCheck('RAG-002', 'rag-poisoning')).toMatchObject({ counted: false, claim: 'hardening' });
    expect(placeCheck('RAG-004', 'rag-poisoning')).toMatchObject({ counted: false, claim: 'hardening' });
    // A claim moved to the other side takes every one of its checks with it: none can stay behind.
    const moved = LIST.map((c) => (c.key === 'scope' ? { ...c, side: NOT_COUNTED } : c));
    const scope = TABLE.filter((e) => e.claim === 'scope');
    expect(scope.length).toBeGreaterThan(1);
    for (const e of scope) expect(placeCheck(e.id, e.category, ENTRIES, moved).counted, e.id).toBe(false);
  });

  it('rests every entry on words of the check\'s own name or description, and is written sorted by the definition text', () => {
    for (const e of TABLE) {
      expect(e.reason.length, `${e.id}: reason`).toBeGreaterThan(0);
      expect(`${DEFINITIONS[e.id].name}\n${DEFINITIONS[e.id].description}`.includes(e.reason), `${e.id}: "${e.reason}" is not the scanner's own text`).toBe(true);
    }
    const text = (id: string) => DEFINITIONS[id].description.toLowerCase();
    const sorted = [...TABLE].sort((a, b) => (text(a.id) < text(b.id) ? -1 : text(a.id) > text(b.id) ? 1 : a.id < b.id ? -1 : 1));
    expect(TABLE.map((e) => e.id)).toEqual(sorted.map((e) => e.id));
  });

  it('fails on a planted fault: an entry given a claim that is not on the list', () => {
    expect(placementProblems(TABLE, CHECK_DEFINITIONS)).toEqual([]);
    const planted = TABLE.map((e) => (e.id === 'SKILL-021' ? { ...e, claim: 'looks-risky' } : e));
    expect(placementProblems(planted)).toEqual(['SKILL-021: "looks-risky" is not a claim of the closed list']);
    expect(placementProblems(planted, CHECK_DEFINITIONS)).toEqual(['SKILL-021: "looks-risky" is not a claim of the closed list']);
    // Such an entry places nothing: the check is counted, so the fault can raise the rate and cannot lower it.
    expect(placeCheck('SKILL-021', 'skill', planted)).toMatchObject({ counted: true, side: 'did-not-fit', claim: null });
    // Put back: the table itself was never touched.
    expect(placementProblems(TABLE, CHECK_DEFINITIONS)).toEqual([]);
    expect(placeCheck('SKILL-021', 'skill')).toMatchObject({ counted: true, side: 'counted', claim: 'exfiltration-combination' });
  });

  it('fails on a planted fault: an entry given a side of its own', () => {
    expect(placementProblems(TABLE)).toEqual([]);
    const refusal = (id: string, field: string) => `${id}: the entry has a field "${field}" of its own; an entry holds id, category, claim, reason and the side comes from the claim`;
    const withSide = TABLE.map((e) => (e.id === 'SKILL-004' ? { ...e, side: 'not counted' } : e));
    expect(placementProblems(withSide)).toEqual([refusal('SKILL-004', 'side')]);
    const withCounted = TABLE.map((e) => (e.id === 'GIT-001' ? { ...e, counted: true } : e));
    expect(placementProblems(withCounted)).toEqual([refusal('GIT-001', 'counted')]);
    // The side an entry writes for itself is never read: the claim still decides.
    expect(placeCheck('SKILL-004', 'skill', withSide)).toMatchObject({ counted: true, side: 'counted', claim: 'scope' });
    expect(placeCheck('GIT-001', 'git', withCounted)).toMatchObject({ counted: false, side: 'not counted', claim: 'hardening' });
    // Put back.
    expect(placementProblems(TABLE)).toEqual([]);
  });

  it('counts the checks of "Credential Security" that claim credentials are taken or sent, and not the one for a secret in the file', () => {
    expect(placeCheck('AST-CRED-001', 'Credential Security')).toMatchObject({ counted: true, side: 'counted', claim: 'credentials' });
    expect(placeCheck('AST-CRED-002', 'Credential Security')).toMatchObject({ counted: true, side: 'counted', claim: 'credentials' });
    expect(placeCheck('AST-CRED-003', 'Credential Security')).toMatchObject({ counted: false, side: 'not counted', claim: 'own-secret' });
    expect(placeCheck('AST-CRED-001', 'Credential Security').placedBy).toMatch(/^counted: .*takes or forwards credentials\. Its definition: "requests, collects or handles credential data"$/);
    expect(isFlagged([finding('AST-CRED-001', 'Credential Security', 'critical')])).toBe(true);
    expect(isFlagged([finding('AST-CRED-003', 'Credential Security', 'critical')])).toBe(false);
  });

  it('counts a check that the table does not hold, or holds under another category', () => {
    const later = placeCheck('GIT-999', 'git');
    expect(later).toMatchObject({ counted: true, side: 'did-not-fit', claim: null });
    expect(later.placedBy).toMatch(/no entry for this check \(category "git"\): counted/);
    const elsewhere = placeCheck('GIT-001', 'another-category');
    expect(elsewhere).toMatchObject({ counted: true, side: 'did-not-fit' });
    expect(elsewhere.placedBy).toMatch(/under another category than "another-category", or gives it a claim that is not on the list: counted/);
  });

  it('says in one sentence of the README what a claim is and what the upper bound is', () => {
    const readme = fs.readFileSync(path.join(BENCH, 'README.md'), 'utf8').replace(/\s+/g, ' ');
    expect(readme).toContain(JUDGEMENT_NOTE);
    expect(JUDGEMENT_NOTE).toBe('A claim is a judgement made per check from its definition, and the upper bound is what the figure would be with no judgement.');
    expect(UPPER_BOUND_RULE).toMatch(/any finding of severity high or critical, in any check/);
  });
});

describe('the results files, against the placement table', () => {
  const BENCH = path.join(__dirname, '..', '..', 'benchmarks', 'benign-skills');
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
        for (const id of s.anyHighOrCritical ?? []) held.add(id);
        for (const id of Object.keys(s.highOrCritical ?? {})) held.add(id);
      }
      for (const split of Object.values<any>(doc.splits)) {
        for (const row of split.topChecks) held.add(row.checkId);
        for (const row of split.upperBound.topChecks) held.add(row.checkId);
      }
      expect([...held].filter((id) => !inMapping.has(id)), `${file}: check ids outside its own mapping`).toEqual([]);
    }
  });

  it('prints in each results file, for every check, the side of its entry\'s claim', () => {
    for (const { file, doc } of results) {
      for (const m of doc.mapping) {
        const entry = TABLE.find((e) => e.id === m.checkId && e.category === m.category)!;
        expect(m.claim, `${file}: ${m.checkId}`).toBe(entry.claim);
        expect(m.side, `${file}: ${m.checkId}`).toBe(SIDE_OF.get(entry.claim));
        expect(m.counted, `${file}: ${m.checkId}`).toBe(SIDE_OF.get(entry.claim) === 'counted');
        expect(m.placedBy, `${file}: ${m.checkId}`).toBe(placeCheck(m.checkId, m.category).placedBy);
        expect(Object.hasOwn(m, 'line'), `${file}: ${m.checkId}`).toBe(false);
      }
      expect(doc.claims.map((c: any) => [c.claim, c.side, c.text]), file).toEqual(CLOSED_LIST.map((c) => [...c]));
      expect(doc.tableByClaim, file).toEqual(entriesByClaim());
      expect(doc.tableEntries, file).toBe(352);
      expect(doc.placingRule, file).toBe(PLACING_RULE);
      expect(doc.flagRule, file).toBe(FLAG_RULE);
      expect(doc.manifest.tokenShapedNamesLeftOut, file).toBe(0);
      // The Markdown beside it: the table grouped by claim, one row per check, each with the side of its claim.
      const md = fs.readFileSync(path.join(BENCH, 'results', file.replace(/\.json$/, '.md')), 'utf8');
      const grouped = md.slice(md.indexOf('## The table, grouped by claim'));
      const rows = [...grouped.matchAll(/^\| ([A-Z0-9-]+) \| `[^`]*` \| (counted|not counted) \| /gm)];
      expect(rows.map((r) => r[1]).sort(), file).toEqual(TABLE.map((e) => e.id).sort());
      for (const r of rows) expect(r[2], `${file}: ${r[1]}`).toBe(SIDE_OF.get(TABLE.find((e) => e.id === r[1])!.claim));
      for (const [, side, text] of CLOSED_LIST) {
        expect(grouped, file).toContain(`### ${text}: ${side}, ${TABLE.filter((e) => LIST.find((c) => c.key === e.claim)!.text === text).length} check(s)`);
      }
    }
  });

  it('holds both figures for every split, each the count its own list of skills gives', () => {
    for (const { file, doc } of results) {
      expect(doc.upperBoundRule, file).toBe(UPPER_BOUND_RULE);
      expect(doc.judgementNote, file).toBe(JUDGEMENT_NOTE);
      const byId = new Map(doc.mapping.map((m: any) => [m.checkId, m]));
      for (const s of doc.skills) {
        const high = Object.keys(s.highOrCritical ?? {}).sort();
        expect(s.anyHighOrCritical, `${file}: ${s.entrySha256}`).toEqual(high);
        expect(s.flaggedBy, `${file}: ${s.entrySha256}`).toEqual(high.filter((id) => (byId.get(id) as any).counted));
        // The same from the fixed list of claims in this test, not from the file's own mapping.
        expect(s.flaggedBy, `${file}: ${s.entrySha256}`).toEqual(high.filter((id) => SIDE_OF.get(TABLE.find((e) => e.id === id)!.claim) === 'counted'));
      }
      for (const split of ['dev', 'held-out']) {
        const own = doc.skills.filter((s: any) => s.split === split);
        const x = doc.splits[split];
        expect({ scanned: x.scanned, flagged: x.flagged, rate: x.rate, interval95: x.interval95 }, `${file}: ${split}`).toEqual(rateRow(own));
        expect(x.topChecks, `${file}: ${split}`).toEqual(checkRanking(own).slice(0, 20));
        const u = x.upperBound;
        expect({ scanned: u.scanned, flagged: u.flagged, rate: u.rate, interval95: u.interval95 }, `${file}: ${split}`).toEqual(rateRow(own, 'anyHighOrCritical'));
        expect(u.topChecks, `${file}: ${split}`).toEqual(checkRanking(own, 'anyHighOrCritical').slice(0, 20));
        expect(u.scanned, `${file}: ${split}`).toBe(x.scanned);
        expect(u.flagged, `${file}: ${split}: the upper bound is not below the figure by claim`).toBeGreaterThanOrEqual(x.flagged);
      }
    }
  });

  it('names the rate as flagged, counted as false positives by assumption, with the upper bound beside it', () => {
    for (const n of fs.readdirSync(path.join(BENCH, 'results')).filter((x) => x.endsWith('.md'))) {
      const md = fs.readFileSync(path.join(BENCH, 'results', n), 'utf8');
      expect(md, n).toContain('Flagged, counted as false positives by assumption');
      expect(md, n).toContain('| Upper bound: any high or critical finding | Upper bound, counted as false positives by assumption |');
      expect(md, n).toContain('| Rank | By claim: check | Skills flagged | Alone | Upper bound: check | Skills with a high or critical finding | Alone |');
      expect(md, n).toContain(JUDGEMENT_NOTE);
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

  it('counts the upper bound the same way, from the list of checks with any high or critical finding', () => {
    const both = [
      { status: 'scanned', flaggedBy: ['A'], anyHighOrCritical: ['A', 'P'] },
      { status: 'scanned', flaggedBy: [], anyHighOrCritical: ['P'] },
      { status: 'scanned', flaggedBy: [], anyHighOrCritical: [] },
      { status: 'failed', flaggedBy: [], anyHighOrCritical: [] },
    ];
    expect(rateRow(both)).toMatchObject({ scanned: 3, flagged: 1 });
    expect(rateRow(both, 'anyHighOrCritical')).toMatchObject({ scanned: 3, flagged: 2 });
    expect(checkRanking(both, 'anyHighOrCritical')).toEqual([
      { checkId: 'P', skillsFlagged: 2, aloneFlagged: 1 },
      { checkId: 'A', skillsFlagged: 1, aloneFlagged: 0 },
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
