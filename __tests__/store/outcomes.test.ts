/**
 * `secure` records what became of each finding of the earlier scan of the same
 * project, in two files of the project's user store.
 *
 * The spawned cells scan one fixture twice with the built CLI under a
 * throwaway `OPENA2A_HOME`, changing the fixture in between: one cause
 * removed, one file left alone, one directory newly listed in `.hmaignore`,
 * one file deleted, one file added. They read the two files back and search
 * them for the made-up tokens and for every message the scans printed.
 *
 * The in-process cells hold the comparison rules that need no scan: identity,
 * the place of a finding, a fix the tool made, and the temporary name.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import {
  existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync,
} from 'node:fs';
import path from 'node:path';
import {
  buildSnapshot, compareWithEarlier, outcomesTurnedOff, placeFindings, readSnapshot, recordOutcomes, writeSnapshot,
  OUTCOME_KINDS, type FindingsSnapshot, type ScanMode,
} from '../../src/store/outcomes';
import { OUTCOME_FILE_NAMES, resolveProjectStore } from '../../src/store/project-store';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFresh);

// Made up, and assembled here so that no line of this file has the shape.
const token = (n: string): string => ['gh', 'p_', `Zq7Lm2Xv9Kd4Rt6Wy8Bn3Hc5Jf1Pg0Sa${n}`.padEnd(36, 'u')].join('');
const TOKENS = { yaml: token('J'), settings: token('I'), svc: token('K'), deploy: token('H'), added: token('N') };

function fixture(): string {
  const dir = realpathSync.native(tempDir('hma-outcomes-fx-'));
  mkdirSync(path.join(dir, 'deploy'));
  mkdirSync(path.join(dir, 'svc'));
  writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'fx', version: '1.0.0' }));
  writeFileSync(path.join(dir, 'config.yaml'), `token: ${TOKENS.yaml}\n`);
  writeFileSync(path.join(dir, 'settings.json'), JSON.stringify({ apiToken: TOKENS.settings }, null, 2) + '\n');
  writeFileSync(path.join(dir, 'svc', 'config.json'), JSON.stringify({ apiToken: TOKENS.svc }, null, 2) + '\n');
  writeFileSync(path.join(dir, 'deploy', '.env'), `API_TOKEN=${TOKENS.deploy}\n`);
  return dir;
}

/** What a person does between the two scans. */
function changeBetweenScans(dir: string): void {
  writeFileSync(path.join(dir, 'config.yaml'), 'token: ${SERVICE_TOKEN}\n');
  writeFileSync(path.join(dir, '.hmaignore'), 'svc/\n');
  rmSync(path.join(dir, 'deploy', '.env'));
  writeFileSync(path.join(dir, '.env.production'), `API_TOKEN=${TOKENS.added}\n`);
}

function secure(dir: string, home: string, args: string[] = [], env: Record<string, string> = {}) {
  const base: NodeJS.ProcessEnv = { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: home, OPENA2A_HOME: path.join(home, 'store') };
  delete base.HMA_OUTCOMES;
  const r = spawnSync(process.execPath, [BUILT_CLI, 'secure', dir, '--static-only', '--no-machine-posture', ...args], {
    encoding: 'utf8',
    timeout: 170_000,
    maxBuffer: 64 * 1024 * 1024,
    env: { ...base, ...env },
  });
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

const parse = (stdout: string): any => JSON.parse(stdout.slice(stdout.indexOf('{')));

function storeOf(dir: string, home: string) {
  const saved = process.env.OPENA2A_HOME;
  process.env.OPENA2A_HOME = path.join(home, 'store');
  try {
    return resolveProjectStore(dir);
  } finally {
    if (saved === undefined) delete process.env.OPENA2A_HOME;
    else process.env.OPENA2A_HOME = saved;
  }
}

const readLines = (file: string): any[] =>
  readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));

function filesUnder(dir: string): string[] {
  return readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile())
    .map((e) => path.relative(dir, path.join(e.parentPath, e.name)))
    .sort();
}

describe('a fixture scanned twice', { timeout: 600_000 }, () => {
  let dir: string;
  let home: string;
  let first: ReturnType<typeof secure>;
  let second: ReturnType<typeof secure>;
  let firstDoc: any;
  let secondDoc: any;
  let snapshotAfterFirst: FindingsSnapshot;
  let lines: any[];
  let snapshotText: string;
  let outcomesText: string;
  let treeBeforeSecond: string[];
  let treeAfterSecond: string[];

  beforeAll(() => {
    dir = fixture();
    home = tempDir('hma-outcomes-home-');
    const store = storeOf(dir, home);
    first = secure(dir, home, ['--json']);
    firstDoc = parse(first.stdout);
    snapshotAfterFirst = JSON.parse(readFileSync(store.findingsSnapshotPath, 'utf8'));
    expect(existsSync(store.outcomesPath)).toBe(false);
    changeBetweenScans(dir);
    treeBeforeSecond = filesUnder(dir);
    second = secure(dir, home, ['--json']);
    treeAfterSecond = filesUnder(dir);
    secondDoc = parse(second.stdout);
    lines = readLines(store.outcomesPath);
    snapshotText = readFileSync(store.findingsSnapshotPath, 'utf8');
    outcomesText = readFileSync(store.outcomesPath, 'utf8');
  });

  const outcomeOf = (checkId: string, file: string) =>
    lines.filter((l) => l.checkId === checkId && l.file === file).map((l) => l.outcome);

  it('the first scan lists the made-up tokens as findings, so the rest of this file measures something', () => {
    const at = firstDoc.findings.filter((f: any) => f.checkId === 'CRED-001').map((f: any) => f.file).sort();
    expect(at).toEqual(['config.yaml', 'deploy/.env', 'settings.json', 'svc/config.json']);
  });

  it('a finding whose cause was removed gives one gone line', () => {
    expect(outcomeOf('CRED-001', 'config.yaml')).toEqual(['gone']);
  });

  it('an unchanged finding gives still_there', () => {
    expect(outcomeOf('CRED-001', 'settings.json')).toEqual(['still_there']);
  });

  it('a finding newly covered by an ignore file gives suppressed, with the channel', () => {
    const line = lines.filter((l) => l.checkId === 'CRED-001' && l.file === 'svc/config.json');
    expect(line.map((l) => l.outcome)).toEqual(['suppressed']);
    expect(line[0].suppressedBy).toBe('hmaignore-path');
  });

  it('a deleted file gives file_gone for each of its findings and no gone', () => {
    const ofDeleted = lines.filter((l) => l.file === 'deploy/.env').map((l) => l.outcome);
    expect(ofDeleted.length).toBeGreaterThan(0);
    expect(new Set(ofDeleted)).toEqual(new Set(['file_gone']));
  });

  it('there is one line for each finding of the earlier snapshot, with the two scan times and the version', () => {
    expect(lines.length).toBe(snapshotAfterFirst.findings.length);
    for (const l of lines) {
      expect(OUTCOME_KINDS).toContain(l.outcome);
      expect(l.earlierScanAt).toBe(snapshotAfterFirst.scanAt);
      expect(Date.parse(l.scanAt)).toBeGreaterThan(Date.parse(l.earlierScanAt));
      expect(l.toolVersion).toBe(secondDoc.hackmyagentVersion);
    }
  });

  it('a new finding is counted as new and gets no line', () => {
    expect(secondDoc.findings.some((f: any) => f.checkId === 'CRED-001' && f.file === '.env.production')).toBe(true);
    expect(lines.some((l) => l.file === '.env.production')).toBe(false);
    expect(secondDoc.outcomes.new).toBeGreaterThanOrEqual(1);
  });

  it('the JSON of the first scan has no outcomes key, and the second carries the six counts and the earlier time', () => {
    expect(Object.keys(firstDoc)).not.toContain('outcomes');
    expect(Object.keys(secondDoc.outcomes).sort()).toEqual(
      ['earlierScanAt', 'file_gone', 'fixed_by_tool', 'gone', 'new', 'still_there', 'suppressed'],
    );
    expect(secondDoc.outcomes.earlierScanAt).toBe(snapshotAfterFirst.scanAt);
    for (const kind of OUTCOME_KINDS) {
      expect(secondDoc.outcomes[kind]).toBe(lines.filter((l) => l.outcome === kind).length);
    }
    // Every other top-level key of the second document is one the first has.
    expect(Object.keys(secondDoc).filter((k) => k !== 'outcomes' && !(k in firstDoc))
      .filter((k) => k !== 'outOfScope' && k !== 'hmaignore')).toEqual([]);
  });

  it('neither file holds a made-up token, a message, a name or a description', () => {
    for (const text of [snapshotText, outcomesText, JSON.stringify(snapshotAfterFirst)]) {
      for (const secret of Object.values(TOKENS)) {
        expect(text).not.toContain(secret);
        expect(text).not.toContain(secret.slice(4, 20));
      }
      for (const f of [...firstDoc.findings, ...secondDoc.findings]) {
        for (const key of ['message', 'name', 'description'] as const) {
          if (typeof f[key] === 'string' && f[key].length > 0) expect(text).not.toContain(f[key]);
        }
      }
    }
  });

  it('a snapshot entry has the identity keys and no other', () => {
    const allowed = new Set(['checkId', 'file', 'line', 'place', 'suppressed', 'suppressedBy']);
    const after: FindingsSnapshot = JSON.parse(snapshotText);
    expect(Object.keys(after).sort()).toEqual(['findings', 'mode', 'scanAt', 'schemaVersion', 'toolVersion']);
    for (const e of [...snapshotAfterFirst.findings, ...after.findings]) {
      expect(Object.keys(e).filter((k) => !allowed.has(k))).toEqual([]);
    }
    const lineKeys = new Set(['checkId', 'file', 'line', 'place', 'earlierScanAt', 'scanAt', 'toolVersion', 'outcome', 'suppressedBy', 'verdict']);
    for (const l of lines) expect(Object.keys(l).filter((k) => !lineKeys.has(k))).toEqual([]);
    const suppressed = after.findings.filter((e) => e.file === 'svc/config.json');
    expect(suppressed.length).toBeGreaterThan(0);
    for (const e of suppressed) expect(e).toMatchObject({ suppressed: true, suppressedBy: 'hmaignore-path' });
  });

  it('the scan leaves the scanned tree as it found it, and no temporary file in the store', () => {
    expect(treeAfterSecond).toEqual(treeBeforeSecond);
    const store = storeOf(dir, home);
    expect(readdirSync(store.root).sort()).toEqual(
      [OUTCOME_FILE_NAMES.snapshot, OUTCOME_FILE_NAMES.outcomes, 'project.json'].sort(),
    );
  });

  it('both scans exit with the code the same scans give with the record turned off', () => {
    // The same fixture and the same change, in a second home, with --no-outcomes.
    const dirOff = fixture();
    const homeOff = tempDir('hma-outcomes-home-');
    const firstOff = secure(dirOff, homeOff, ['--json', '--no-outcomes']);
    changeBetweenScans(dirOff);
    const secondOff = secure(dirOff, homeOff, ['--json', '--no-outcomes']);
    // Measured on the build before this change: 1 and 1.
    expect([firstOff.status, secondOff.status]).toEqual([1, 1]);
    expect([first.status, second.status]).toEqual([1, 1]);
    const a = parse(secondOff.stdout);
    expect(a.outcomes).toBeUndefined();
    // The scans themselves agree, finding by finding and in the score.
    const ids = (doc: any) => doc.findings.map((f: any) => `${f.checkId} ${f.file} ${f.line ?? ''} ${f.severity}`);
    expect(ids(secondDoc)).toEqual(ids(a));
    expect(secondDoc.score).toBe(a.score);
    expect(secondDoc.exitCode).toBe(a.exitCode);
    // With --no-outcomes neither file exists.
    const store = storeOf(dirOff, homeOff);
    expect(existsSync(store.findingsSnapshotPath)).toBe(false);
    expect(existsSync(store.outcomesPath)).toBe(false);
  });

  it('the text report of a third scan gains one line with the counts, and a first scan has none', () => {
    const third = secure(dir, home);
    const said = third.stdout.split('\n').filter((l) => l.startsWith('Since the scan of '));
    expect(said.length).toBe(1);
    expect(said[0]).toMatch(/: \d+ gone, \d+ fixed by the tool, \d+ suppressed, \d+ still there, \d+ in a file that is gone, \d+ new$/);
    expect(third.status).toBe(second.status);
    const fresh = secure(fixture(), tempDir('hma-outcomes-home-'));
    expect(fresh.stdout).not.toContain('Since the scan of ');
  });
});

describe('when nothing is written', { timeout: 600_000 }, () => {
  it('HMA_OUTCOMES=off writes neither file', () => {
    const dir = fixture();
    const home = tempDir('hma-outcomes-home-');
    const r = secure(dir, home, ['--json'], { HMA_OUTCOMES: 'off' });
    expect(r.status).toBe(1);
    const store = storeOf(dir, home);
    expect(existsSync(store.findingsSnapshotPath)).toBe(false);
    expect(existsSync(store.outcomesPath)).toBe(false);
  });

  it('a scan of a single file and a scan with a benchmark write no snapshot', () => {
    const dir = fixture();
    const home = tempDir('hma-outcomes-home-');
    secure(path.join(dir, 'config.yaml'), home, ['--json']);
    secure(dir, home, ['--json', '-b', 'oasb-1']);
    const projects = path.join(home, 'store', 'projects');
    const written = existsSync(projects) ? filesUnder(projects).map((f) => path.basename(f)) : [];
    expect(written).not.toContain(OUTCOME_FILE_NAMES.snapshot);
    expect(written).not.toContain(OUTCOME_FILE_NAMES.outcomes);
  });

  it('a fix the tool made is recorded as fixed_by_tool and never afterwards as gone', () => {
    const dir = fixture();
    writeFileSync(path.join(dir, '.env'), `API_TOKEN=${token('E')}\n`, { mode: 0o644 });
    const home = tempDir('hma-outcomes-home-');
    const store = storeOf(dir, home);
    secure(dir, home, ['--json']);
    const before: FindingsSnapshot = JSON.parse(readFileSync(store.findingsSnapshotPath, 'utf8'));
    expect(before.findings.some((e) => e.checkId === 'PERM-001' && e.file === '.env')).toBe(true);
    const fixed = parse(secure(dir, home, ['--json', '--fix']).stdout);
    expect(fixed.findings.some((f: any) => f.checkId === 'PERM-001' && f.fixed === true)).toBe(true);
    const afterFix = readLines(store.outcomesPath);
    expect(afterFix.filter((l) => l.checkId === 'PERM-001').map((l) => l.outcome)).toEqual(['fixed_by_tool']);
    secure(dir, home, ['--json']);
    const all = readLines(store.outcomesPath);
    expect(all.filter((l) => l.checkId === 'PERM-001').map((l) => l.outcome)).toEqual(['fixed_by_tool']);
  });
});

describe('the comparison rules', () => {
  const mode: ScanMode = { scanDepth: 'standard', staticOnly: false, deep: false, includeDist: false, projectType: 'library' };
  const meta = { scanAt: '2026-01-02T00:00:00.000Z', toolVersion: '9.9.9', mode };
  const earlierMeta = { ...meta, scanAt: '2026-01-01T00:00:00.000Z' };

  it('the place is the order by line among the same check in the same file', () => {
    const placed = placeFindings([
      { checkId: 'A-1', file: 'x', line: 30 },
      { checkId: 'A-1', file: 'x', line: 4 },
      { checkId: 'A-1', file: 'y', line: 30 },
      { checkId: 'B-1', file: 'x' },
    ]);
    expect(placed.map((p) => [p.at.checkId, p.at.file, p.at.line, p.place])).toEqual([
      ['A-1', 'x', 4, 1], ['A-1', 'x', 30, 2], ['A-1', 'y', 30, 1], ['B-1', 'x', undefined, 1],
    ]);
  });

  it('a finding that only moved to another line is still_there: the line is not part of the identity', () => {
    const earlier = buildSnapshot([{ checkId: 'A-1', file: 'x', line: 4 }], earlierMeta);
    const { lines, summary } = compareWithEarlier(earlier, [{ checkId: 'A-1', file: 'x', line: 19 }], { ...meta, fileExists: () => true });
    expect(lines.map((l) => [l.outcome, l.line, l.place])).toEqual([['still_there', 4, 1]]);
    expect(summary).toMatchObject({ still_there: 1, gone: 0, new: 0, earlierScanAt: earlierMeta.scanAt });
  });

  it('the first of two removed leaves one still_there and one gone', () => {
    const earlier = buildSnapshot([{ checkId: 'A-1', file: 'x', line: 4 }, { checkId: 'A-1', file: 'x', line: 9 }], earlierMeta);
    const { summary } = compareWithEarlier(earlier, [{ checkId: 'A-1', file: 'x', line: 8 }], { ...meta, fileExists: () => true });
    expect(summary).toMatchObject({ still_there: 1, gone: 1, file_gone: 0, new: 0 });
  });

  it('a finding fixed by the tool in this run is fixed_by_tool and is left out of the snapshot written', () => {
    const earlier = buildSnapshot([{ checkId: 'A-1', file: 'x' }, { checkId: 'B-1', file: 'x' }], earlierMeta);
    const current = [{ checkId: 'A-1', file: 'x', fixedByTool: true }, { checkId: 'B-1', file: 'x' }];
    const { lines } = compareWithEarlier(earlier, current, { ...meta, fileExists: () => true });
    expect(lines.map((l) => [l.checkId, l.outcome])).toEqual([['A-1', 'fixed_by_tool'], ['B-1', 'still_there']]);
    expect(buildSnapshot(current, meta).findings.map((e) => e.checkId)).toEqual(['B-1']);
  });

  it('a verdict the caller holds for the same identity is copied into the line, and no other line gets one', () => {
    const earlier = buildSnapshot([{ checkId: 'A-1', file: 'x' }, { checkId: 'B-1', file: 'x' }], earlierMeta);
    const { lines } = compareWithEarlier(earlier, [], {
      ...meta,
      fileExists: () => true,
      verdictFor: (id) => (id.checkId === 'A-1' && id.file === 'x' && id.place === 1 ? 'real' : undefined),
    });
    expect(lines.map((l) => [l.checkId, l.verdict])).toEqual([['A-1', 'real'], ['B-1', undefined]]);
    expect(Object.keys(lines[1])).not.toContain('verdict');
  });

  it('two scans that did not run the same checks are not compared, and the snapshot is still replaced', () => {
    const root = realpathSync.native(tempDir('hma-outcomes-unit-'));
    const store = {
      findingsSnapshotPath: path.join(root, 'snapshot.json'),
      outcomesPath: path.join(root, 'lines.jsonl'),
      ensure: () => undefined,
    };
    const first = recordOutcomes({ store, scannedDir: root, current: [{ checkId: 'A-1', file: 'x' }], ...earlierMeta });
    expect(first).toBeUndefined();
    const quick = recordOutcomes({ store, scannedDir: root, current: [], ...meta, mode: { ...mode, scanDepth: 'quick' } });
    expect(quick).toBeUndefined();
    expect(existsSync(store.outcomesPath)).toBe(false);
    expect(readSnapshot(store.findingsSnapshotPath)?.mode.scanDepth).toBe('quick');
    // Same checks again: compared. `x` is not in the directory, so nothing is `gone`.
    const again = recordOutcomes({ store, scannedDir: root, current: [{ checkId: 'A-1', file: 'x' }], ...meta, mode: { ...mode, scanDepth: 'quick' } });
    expect(again).toMatchObject({ new: 1, gone: 0, file_gone: 0 });
    expect(readdirSync(root).sort()).toEqual(['snapshot.json']);
  });

  it('the snapshot is written under another name and renamed, and a file that is not a snapshot is read as none', () => {
    const root = realpathSync.native(tempDir('hma-outcomes-unit-'));
    const file = path.join(root, 'snapshot.json');
    writeFileSync(file, '{"schemaVersion":1,"scanAt":"x"');
    expect(readSnapshot(file)).toBeUndefined();
    writeSnapshot(file, buildSnapshot([{ checkId: 'A-1', file: 'x', line: 2, suppressedBy: 'ignore-flag' }], meta));
    expect(readdirSync(root)).toEqual(['snapshot.json']);
    expect(readSnapshot(file)?.findings).toEqual([
      { checkId: 'A-1', file: 'x', line: 2, place: 1, suppressed: true, suppressedBy: 'ignore-flag' },
    ]);
  });

  it('the flag and the variable turn it off, and nothing else does', () => {
    expect(outcomesTurnedOff(false, {})).toBe(true);
    expect(outcomesTurnedOff(undefined, { HMA_OUTCOMES: 'off' })).toBe(true);
    expect(outcomesTurnedOff(true, { HMA_OUTCOMES: 'OFF' })).toBe(true);
    expect(outcomesTurnedOff(true, {})).toBe(false);
    expect(outcomesTurnedOff(undefined, { HMA_OUTCOMES: 'on' })).toBe(false);
  });
});

describe('where the names and the record are read', () => {
  const SRC = path.resolve(__dirname, '../../src');
  const sources = (readdirSync(SRC, { recursive: true }) as string[])
    .filter((f) => f.endsWith('.ts') && !f.endsWith('.d.ts'))
    .map((f) => ({ rel: f.split(path.sep).join('/'), text: readFileSync(path.join(SRC, f), 'utf8') }));

  it('the two file names are spelled in project-store.ts and in no other source file', () => {
    for (const name of Object.values(OUTCOME_FILE_NAMES)) {
      expect(sources.filter((s) => s.text.includes(name)).map((s) => s.rel)).toEqual(['store/project-store.ts']);
    }
  });

  it('only the CLI imports the outcomes module: no telemetry, registry or contribution code reads it', () => {
    const importers = sources.filter((s) => /from '[^']*store\/outcomes(\.js)?'/.test(s.text)).map((s) => s.rel);
    expect(importers).toEqual(['cli.ts']);
    const readers = sources
      .filter((s) => /findingsSnapshotPath|outcomesPath|OUTCOME_FILE_NAMES/.test(s.text))
      .map((s) => s.rel)
      .sort();
    expect(readers).toEqual(['cli.ts', 'store/outcomes.ts', 'store/project-store.ts']);
  });

  it('secure --help says where the two files are and how to turn them off', () => {
    const r = spawnSync(process.execPath, [BUILT_CLI, 'secure', '--help'], { encoding: 'utf8', timeout: 60_000 });
    for (const said of [OUTCOME_FILE_NAMES.snapshot, OUTCOME_FILE_NAMES.outcomes, 'projects/<key>/', '--no-outcomes', 'HMA_OUTCOMES=off']) {
      expect(r.stdout).toContain(said);
    }
    const from = r.stdout.indexOf('What became of earlier findings');
    const section = r.stdout.slice(from, r.stdout.indexOf('Backups (--fix):')).split('\n');
    expect(from).toBeGreaterThan(-1);
    expect(section.length).toBeGreaterThan(10);
    for (const line of section) expect(line.length, `wider than 80 columns: ${line}`).toBeLessThanOrEqual(80);
  });
});
