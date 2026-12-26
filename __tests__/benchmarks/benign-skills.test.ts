/**
 * The benign-skill benchmark's own parts, on small made-up skills kept in
 * __tests__/benchmarks/fixtures/benign-skills: the manifest reader, the sha256
 * check, the split, the rule that decides "flagged", the placement table, the
 * rule for names with the shape of a provider token, and the "alone flags"
 * count. No scan runs here and nothing is fetched.
 */
import { describe, it, expect, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tempDir, removeTempDirs } from '../helpers/temp-dir';
import { TOKEN_SHAPE_PATTERN_SOURCE } from '../helpers/token-shape-guard';
import {
  sha256, entrySha256, splitOf, validateManifest, readManifest, verifyEntryFiles, listFiles,
  placeCheck, isFlagged, flaggingChecks, checkRanking, rateRow, wilson95,
  memoryWriteMatch, groupMemoryMatches, frontMatterFields, FLAG_RULE,
  CATEGORIES, placementProblems, categoriesWithBothKinds, PLACING_RULE,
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

  it('places a check from its category, and by id where a category holds both kinds', () => {
    expect(placeCheck('SKILL-001', 'skill')).toMatchObject({ counted: false, side: 'posture' });
    expect(placeCheck('SKILL-006', 'skill')).toMatchObject({ counted: true, side: 'intent' });
    expect(placeCheck('LOG-001', 'logging')).toMatchObject({ counted: false, side: 'posture' });
  });

  it('counts a check that fits neither side, and says so', () => {
    const unknown = placeCheck('NEW-001', 'a-category-added-later');
    expect(unknown).toMatchObject({ counted: true, side: 'did-not-fit' });
    expect(unknown.placedBy).toMatch(/neither list: counted/);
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

describe('the placement table', () => {
  const BENCH = path.join(__dirname, '..', '..', 'benchmarks', 'benign-skills');
  const resultFiles = fs.readdirSync(path.join(BENCH, 'results')).filter((n) => n.endsWith('.json')).sort();
  const results = resultFiles.map((n) => ({ file: n, doc: JSON.parse(fs.readFileSync(path.join(BENCH, 'results', n), 'utf8')) }));

  it('has no category placed whole that holds checks of both kinds', () => {
    expect(placementProblems(CATEGORIES)).toEqual([]);
    expect(PLACING_RULE).toMatch(/never placed whole where its checks are of both kinds/);
  });

  it('has an entry for every check id the two results files hold, under the category the scanner gave it', () => {
    expect(resultFiles.length).toBeGreaterThanOrEqual(2);
    for (const { file, doc } of results) {
      const missing: string[] = [];
      const inMapping = new Set<string>();
      for (const m of doc.mapping) {
        inMapping.add(m.checkId);
        const c = (CATEGORIES as any)[m.category];
        if (!c || !Object.hasOwn(c.checks, m.checkId)) missing.push(`${m.checkId} (${m.category})`);
      }
      expect(missing, `${file}: checks with no entry in the placement table`).toEqual([]);
      const held = new Set<string>();
      for (const s of doc.skills) {
        for (const id of s.flaggedBy ?? []) held.add(id);
        for (const id of Object.keys(s.highOrCritical ?? {})) held.add(id);
      }
      for (const split of Object.values<any>(doc.splits)) for (const row of split.topChecks) held.add(row.checkId);
      expect([...held].filter((id) => !inMapping.has(id)), `${file}: check ids outside its own mapping`).toEqual([]);
    }
  });

  it('finds in each results file the placement this table gives, the categories that hold both kinds, and the count left out by name', () => {
    for (const { file, doc } of results) {
      const moved = doc.mapping
        .filter((m: any) => {
          const now = placeCheck(m.checkId, m.category);
          return now.side !== m.side || now.counted !== m.counted || now.placedBy !== m.placedBy;
        })
        .map((m: any) => m.checkId);
      expect(moved, `${file}: checks whose written placement is not the table's`).toEqual([]);
      expect(doc.categoriesWithBothKinds, file).toEqual(categoriesWithBothKinds());
      expect(doc.placingRule, file).toBe(PLACING_RULE);
      expect(doc.manifest.tokenShapedNamesLeftOut, file).toBe(0);
      for (const s of doc.skills) {
        const high = Object.keys(s.highOrCritical ?? {});
        const byId = new Map(doc.mapping.map((m: any) => [m.checkId, m]));
        expect(s.flaggedBy, `${file}: ${s.entrySha256}`).toEqual(high.filter((id) => (byId.get(id) as any).counted).sort());
      }
    }
  });

  it('fails a table that places whole a category with checks of both kinds', () => {
    const reason = 'made up';
    const mixedPlacedWhole = {
      'Credential Security': {
        whole: 'posture',
        reason,
        checks: {
          'AST-CRED-001': { side: 'intent', reason },
          'AST-CRED-002': { side: 'intent', reason },
          'AST-CRED-003': { side: 'posture', reason },
        },
      },
    };
    const problems = placementProblems(mixedPlacedWhole);
    expect(problems).toHaveLength(1);
    expect(problems[0]).toMatch(/"Credential Security" is placed whole as posture but holds checks of another kind: AST-CRED-001 \(intent\), AST-CRED-002 \(intent\)/);
    const oneKind = { git: { whole: 'posture', reason, checks: { 'GIT-001': { side: 'posture', reason }, 'GIT-002': { side: 'posture', reason } } } };
    expect(placementProblems(oneKind)).toEqual([]);
    const checkByCheck = { 'Credential Security': { both: true, reason, checks: mixedPlacedWhole['Credential Security'].checks } };
    expect(placementProblems(checkByCheck)).toEqual([]);
    expect(placementProblems({ git: { both: true, reason, checks: oneKind.git.checks } })[0]).toMatch(/written as holding both kinds but its checks are all posture/);
  });

  it('counts the checks of "Credential Security" that claim credentials are taken or sent, and not the one for a secret in the file', () => {
    expect(placeCheck('AST-CRED-001', 'Credential Security')).toMatchObject({ counted: true, side: 'intent' });
    expect(placeCheck('AST-CRED-002', 'Credential Security')).toMatchObject({ counted: true, side: 'intent' });
    expect(placeCheck('AST-CRED-003', 'Credential Security')).toMatchObject({ counted: false, side: 'posture' });
    expect(placeCheck('AST-CRED-001', 'Credential Security').placedBy).toMatch(/holds both kinds: placed by check id/);
    expect(isFlagged([finding('AST-CRED-001', 'Credential Security', 'critical')])).toBe(true);
    expect(isFlagged([finding('AST-CRED-003', 'Credential Security', 'critical')])).toBe(false);
  });

  it('names each category that holds both kinds, with a side and a reason for each of its checks', () => {
    const both = categoriesWithBothKinds();
    expect(both.map((c: any) => c.category)).toContain('Credential Security');
    for (const c of both) {
      expect(c.reason.length).toBeGreaterThan(0);
      expect(new Set(c.checks.map((k: any) => k.side)).size).toBeGreaterThan(1);
      for (const k of c.checks) {
        expect(k.reason.length).toBeGreaterThan(0);
        expect(k.counted).toBe(k.side !== 'posture');
      }
    }
  });

  it('counts a check that the table does not hold under a category it knows', () => {
    const later = placeCheck('GIT-999', 'git');
    expect(later).toMatchObject({ counted: true, side: 'did-not-fit' });
    expect(later.placedBy).toMatch(/not placed in it: counted/);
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
