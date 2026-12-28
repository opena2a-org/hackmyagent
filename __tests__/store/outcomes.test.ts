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
  chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync,
} from 'node:fs';
import path from 'node:path';
import {
  buildSnapshot, compareWithEarlier, outcomesTurnedOff, placeFindings, readSnapshot, recordOutcomes, scanModeOf, writeSnapshot,
  OUTCOME_KINDS, type FindingsSnapshot, type LayersRun, type ScanMode,
} from '../../src/store/outcomes';
import { OUTCOME_FILE_NAMES, resolveProjectStore } from '../../src/store/project-store';
import { HardeningScanner } from '../../src/hardening/scanner';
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

  // The check id of the finding is set aside in the run that fixes it. The
  // fix is still the tool's, so the line says so.
  describe.each([
    {
      channel: '--ignore on the command line',
      setAside: (_dir: string): string[] => ['--ignore', 'PERM-001'],
    },
    {
      channel: 'a check id rule in the ignore file',
      setAside: (dir: string): string[] => { writeFileSync(path.join(dir, '.hmaignore'), '!PERM-001\n'); return []; },
    },
  ])('a fix the tool made on a check set aside by $channel', ({ setAside }) => {
    const modeOf = (file: string): number => statSync(file).mode & 0o777;

    it('is recorded as fixed_by_tool, not as gone, when the earlier scan listed the finding', () => {
      const dir = fixture();
      const env = path.join(dir, '.env');
      writeFileSync(env, `API_TOKEN=${token('E')}\n`, { mode: 0o644 });
      chmodSync(env, 0o644);
      const home = tempDir('hma-outcomes-home-');
      const store = storeOf(dir, home);
      secure(dir, home, ['--json']);
      const before: FindingsSnapshot = JSON.parse(readFileSync(store.findingsSnapshotPath, 'utf8'));
      expect(before.findings.filter((e) => e.checkId === 'PERM-001' && e.file === '.env').map((e) => e.suppressed)).toEqual([false]);

      const fixRun = secure(dir, home, ['--json', '--fix', ...setAside(dir)]);
      const fixDoc = parse(fixRun.stdout);
      // The run did fix the file, and did not list the finding.
      expect(modeOf(env)).toBe(0o600);
      expect(fixDoc.findings.some((f: any) => f.checkId === 'PERM-001')).toBe(false);
      const ofPerm = () => readLines(store.outcomesPath).filter((l) => l.checkId === 'PERM-001' && l.file === '.env').map((l) => l.outcome);
      expect(ofPerm()).toEqual(['fixed_by_tool']);
      // The count of the report is the count of the lines, this one among them.
      const fixedLines = readLines(store.outcomesPath).filter((l) => l.outcome === 'fixed_by_tool');
      expect(fixedLines.some((l) => l.checkId === 'PERM-001')).toBe(true);
      expect(fixDoc.outcomes.fixed_by_tool).toBe(fixedLines.length);
      // The fixed finding leaves the snapshot, so the next scan writes no second line for it.
      const after: FindingsSnapshot = JSON.parse(readFileSync(store.findingsSnapshotPath, 'utf8'));
      expect(after.findings.some((e) => e.checkId === 'PERM-001' && e.file === '.env')).toBe(false);
      secure(dir, home, ['--json']);
      expect(ofPerm()).toEqual(['fixed_by_tool']);
    });

    it('is recorded as fixed_by_tool when the earlier scan had it set aside too', () => {
      const dir = fixture();
      const env = path.join(dir, '.env');
      writeFileSync(env, `API_TOKEN=${token('E')}\n`, { mode: 0o644 });
      chmodSync(env, 0o644);
      const home = tempDir('hma-outcomes-home-');
      const store = storeOf(dir, home);
      const flags = setAside(dir);
      secure(dir, home, ['--json', ...flags]);
      const before: FindingsSnapshot = JSON.parse(readFileSync(store.findingsSnapshotPath, 'utf8'));
      expect(before.findings.filter((e) => e.checkId === 'PERM-001' && e.file === '.env').map((e) => e.suppressed)).toEqual([true]);

      const fixDoc = parse(secure(dir, home, ['--json', '--fix', ...flags]).stdout);
      expect(modeOf(env)).toBe(0o600);
      const ofPerm = readLines(store.outcomesPath).filter((l) => l.checkId === 'PERM-001' && l.file === '.env');
      expect(ofPerm.map((l) => l.outcome)).toEqual(['fixed_by_tool']);
      // A fix is not a suppression: the line carries no channel.
      expect(ofPerm[0]).not.toHaveProperty('suppressedBy');
      expect(fixDoc.outcomes.suppressed).toBe(0);
      expect(fixDoc.outcomes.fixed_by_tool).toBe(readLines(store.outcomesPath).filter((l) => l.outcome === 'fixed_by_tool').length);
    });
  });
});

describe('the comparison rules', () => {
  const mode: ScanMode = {
    scanDepth: 'standard', staticOnly: false, deep: false, includeDist: false, projectType: 'library',
    layers: { static: 'full', structural: 'full', semantic: 'full', deep: 'off' }, checksLeftOut: [], semanticIntegrity: 'CLEAN',
  };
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

  it('a finding fixed by the tool in this run while its check is set aside is fixed_by_tool, with no channel, and leaves the snapshot', () => {
    const earlier = buildSnapshot([{ checkId: 'A-1', file: 'x' }, { checkId: 'A-1', file: 'y', suppressedBy: 'ignore-flag' }], earlierMeta);
    const current = [
      { checkId: 'A-1', file: 'x', suppressedBy: 'ignore-flag', fixedByTool: true },
      { checkId: 'A-1', file: 'y', suppressedBy: 'ignore-flag' },
    ];
    const { lines, summary } = compareWithEarlier(earlier, current, { ...meta, fileExists: () => true });
    expect(lines.map((l) => [l.file, l.outcome, l.suppressedBy])).toEqual([['x', 'fixed_by_tool', undefined], ['y', 'suppressed', 'ignore-flag']]);
    expect(summary).toMatchObject({ fixed_by_tool: 1, suppressed: 1, gone: 0, still_there: 0, new: 0 });
    expect(buildSnapshot(current, meta).findings.map((e) => e.file)).toEqual(['y']);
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

describe('a layer that did not run in the later scan', { timeout: 600_000 }, () => {
  const layers: LayersRun = { static: 'full', structural: 'full', semantic: 'full', deep: 'full' };
  const mode: ScanMode = {
    scanDepth: 'standard', staticOnly: false, deep: true, includeDist: false, projectType: 'library',
    layers, checksLeftOut: [], semanticIntegrity: 'CLEAN',
  };
  const earlierMeta = { scanAt: '2026-01-01T00:00:00.000Z', toolVersion: '9.9.9', mode };
  const laterAt = '2026-01-02T00:00:00.000Z';
  // One finding of each layer, on a file that is still there at the later scan.
  const earlierFindings = [
    { checkId: 'CRED-001', file: 'kept.txt', line: 1 },
    { checkId: 'SEM-LLM-001', file: 'kept.txt', line: 2 },
    { checkId: 'AST-PROMPT-001', file: 'kept.txt', line: 3 },
  ];

  function seeded() {
    const root = realpathSync.native(tempDir('hma-outcomes-layer-'));
    const scanned = path.join(root, 'tree');
    mkdirSync(scanned);
    writeFileSync(path.join(scanned, 'kept.txt'), 'kept\n');
    const store = {
      findingsSnapshotPath: path.join(root, 'snapshot.json'),
      outcomesPath: path.join(root, 'lines.jsonl'),
      ensure: () => undefined,
    };
    expect(recordOutcomes({ store, scannedDir: scanned, current: earlierFindings, ...earlierMeta })).toBeUndefined();
    return { store, scanned };
  }
  const gone = (file: string): string[] =>
    existsSync(file) ? readLines(file).filter((l) => l.outcome === 'gone').map((l) => l.checkId) : [];

  it('a later --deep scan whose deep layer did not run writes no gone line for a deep finding on an unchanged file', () => {
    const { store, scanned } = seeded();
    const later = recordOutcomes({
      store, scannedDir: scanned, current: [earlierFindings[0], earlierFindings[2]],
      scanAt: laterAt, toolVersion: '9.9.9', mode: { ...mode, layers: { ...layers, deep: 'none' } },
    });
    expect(gone(store.outcomesPath)).toEqual([]);
    expect(later).toBeUndefined();
    expect(existsSync(store.outcomesPath)).toBe(false);
  });

  it('a later scan whose semantic pass did not run writes no gone line for a semantic finding', () => {
    const { store, scanned } = seeded();
    const later = recordOutcomes({
      store, scannedDir: scanned, current: [earlierFindings[0], earlierFindings[1]],
      scanAt: laterAt, toolVersion: '9.9.9',
      mode: { ...mode, layers: { ...layers, semantic: 'none' }, semanticIntegrity: 'UNAVAILABLE' },
    });
    expect(gone(store.outcomesPath)).toEqual([]);
    expect(later).toBeUndefined();
    expect(existsSync(store.outcomesPath)).toBe(false);
  });

  it('a later scan whose structural pass failed writes no gone line', () => {
    const { store, scanned } = seeded();
    recordOutcomes({
      store, scannedDir: scanned, current: [earlierFindings[0]],
      scanAt: laterAt, toolVersion: '9.9.9', mode: { ...mode, layers: { ...layers, structural: 'none' } },
    });
    expect(gone(store.outcomesPath)).toEqual([]);
    expect(existsSync(store.outcomesPath)).toBe(false);
  });

  it.each(['static', 'structural', 'semantic', 'deep'] as const)(
    'a later scan whose %s layer ran in part writes no line and leaves the earlier snapshot in place',
    (layer) => {
      const { store, scanned } = seeded();
      const before = readFileSync(store.findingsSnapshotPath, 'utf8');
      const later = recordOutcomes({
        store, scannedDir: scanned, current: [],
        scanAt: laterAt, toolVersion: '9.9.9', mode: { ...mode, layers: { ...layers, [layer]: 'part' } },
      });
      expect(later).toBeUndefined();
      expect(existsSync(store.outcomesPath)).toBe(false);
      expect(readFileSync(store.findingsSnapshotPath, 'utf8')).toBe(before);
    },
  );

  it('a path that now leads out of the scanned tree, or is no longer a file, is file_gone and never gone', () => {
    const { store, scanned } = seeded();
    const outside = path.join(path.dirname(scanned), 'outside.txt');
    writeFileSync(outside, 'elsewhere\n');
    writeFileSync(path.join(scanned, 'real.txt'), 'in the tree\n');
    // Four more earlier findings, each on a path that changes kind before the later scan.
    const more = ['out.txt', 'in.txt', 'dangling.txt', 'dir'].map((file) => ({ checkId: 'CRED-001', file, line: 1 }));
    for (const f of more.slice(0, 3)) writeFileSync(path.join(scanned, f.file), 'x\n');
    mkdirSync(path.join(scanned, 'dir'));
    recordOutcomes({ store, scannedDir: scanned, current: [...earlierFindings, ...more], ...earlierMeta, scanAt: '2026-01-01T12:00:00.000Z' });
    rmSync(store.outcomesPath, { force: true });
    for (const f of more.slice(0, 3)) rmSync(path.join(scanned, f.file));
    symlinkSync(outside, path.join(scanned, 'out.txt'));
    symlinkSync(path.join(scanned, 'real.txt'), path.join(scanned, 'in.txt'));
    symlinkSync(path.join(scanned, 'nowhere'), path.join(scanned, 'dangling.txt'));
    const later = recordOutcomes({ store, scannedDir: scanned, current: earlierFindings, scanAt: laterAt, toolVersion: '9.9.9', mode });
    const by = Object.fromEntries(readLines(store.outcomesPath).filter((l) => l.checkId === 'CRED-001').map((l) => [l.file, l.outcome]));
    expect(by).toEqual({ 'kept.txt': 'still_there', 'out.txt': 'file_gone', 'in.txt': 'gone', 'dangling.txt': 'file_gone', dir: 'gone' });
    expect(later).toMatchObject({ gone: 2, file_gone: 2 });
  });

  it('the comparison itself declines: no caller gets a gone line across two scans that ran different layers', () => {
    const earlier = buildSnapshot(earlierFindings, earlierMeta);
    for (const laterMode of [
      { ...mode, layers: { ...layers, deep: 'none' as const } },
      { ...mode, layers: { ...layers, semantic: 'none' as const } },
      { ...mode, layers: { ...layers, deep: 'part' as const } },
      { ...mode, checksLeftOut: ['checkGitSecurity'] },
      { ...mode, semanticIntegrity: 'DEGRADE' },
    ]) {
      const compared = compareWithEarlier(earlier, [], { scanAt: laterAt, toolVersion: '9.9.9', mode: laterMode, fileExists: () => true });
      expect(compared.lines).toEqual([]);
      expect(compared.summary).toBeUndefined();
    }
    // The same layers in full: the three findings are gone.
    const same = compareWithEarlier(earlier, [], { scanAt: laterAt, toolVersion: '9.9.9', mode, fileExists: () => true });
    expect(same.summary).toMatchObject({ gone: 3 });
  });

  it('a snapshot of a scan that ran a layer in part is not written, whoever asks', () => {
    const root = realpathSync.native(tempDir('hma-outcomes-layer-'));
    const file = path.join(root, 'snapshot.json');
    const partial = buildSnapshot(earlierFindings, { ...earlierMeta, mode: { ...mode, layers: { ...layers, deep: 'part' } } });
    expect(writeSnapshot(file, partial)).toBe(false);
    expect(readdirSync(root)).toEqual([]);
  });

  it('a snapshot that does not say how far each layer ran is read as none', () => {
    const root = realpathSync.native(tempDir('hma-outcomes-layer-'));
    const file = path.join(root, 'snapshot.json');
    const { layers: _left, ...withoutLayers } = mode;
    writeFileSync(file, JSON.stringify({ schemaVersion: 1, scanAt: laterAt, toolVersion: '9.9.9', mode: withoutLayers, findings: [] }));
    expect(readSnapshot(file)).toBeUndefined();
  });

  // What the scan itself says ran, read off its result: the caller states no layer by hand.
  const asked = { scanDepth: 'standard', staticOnly: false, deep: true, includeDist: false };
  const ranClean = {
    result: { findings: [], projectType: 'library', coverage: { executions: [{ method: 'checkA', completed: true }], truncations: [], unreadableInputs: { count: 0 } } },
    semantic: { nanomindUsed: true, compileSetTruncated: false, integrityStatus: 'CLEAN' },
    passesFailed: [] as string[],
  };
  const notRun = { checkId: 'SEM-LLM-NOT-ANALYZED', name: 'Deep analysis did not run', passed: false, file: '.' };
  const notRead = { checkId: 'SEM-LLM-NOT-ANALYZED', name: 'Deep analysis did not complete for this file', passed: false, file: 'a.md' };

  it('the deep layer is read off the scan: none when it could not run, part when one file got no answer', () => {
    expect(scanModeOf({ asked, ...ranClean }).layers).toEqual(layers);
    expect(scanModeOf({ asked, ...ranClean, result: { ...ranClean.result, findings: [notRun] } }).layers.deep).toBe('none');
    expect(scanModeOf({ asked, ...ranClean, result: { ...ranClean.result, findings: [notRead] } }).layers.deep).toBe('part');
    expect(scanModeOf({ asked: { ...asked, deep: false }, ...ranClean }).layers.deep).toBe('off');
  });

  it('setting the record aside with --ignore does not turn the deep layer back to full', () => {
    const row = (name: string) => [{ checkId: 'SEM-LLM-NOT-ANALYZED', name, category: 'Credential Protection', severity: 'medium', count: 1 }];
    const aside = (name: string) => scanModeOf({ asked, ...ranClean, result: { ...ranClean.result, findings: [], suppressed: row(name) } }).layers.deep;
    expect(aside(notRun.name)).toBe('none');
    expect(aside(notRead.name)).toBe('part');
  });

  it('the semantic pass is read off the scan: none when it did not run, part when capped, off with --static-only', () => {
    const sem = (semantic: typeof ranClean.semantic & { artifactsFailed?: number }, staticOnly = false) =>
      scanModeOf({ asked: { ...asked, staticOnly }, ...ranClean, semantic });
    expect(sem({ nanomindUsed: false, compileSetTruncated: false, integrityStatus: 'UNAVAILABLE' }).layers.semantic).toBe('none');
    expect(sem({ nanomindUsed: false, compileSetTruncated: false, integrityStatus: 'QUARANTINE' }).layers.semantic).toBe('none');
    expect(sem({ nanomindUsed: true, compileSetTruncated: true, integrityStatus: 'CLEAN' }).layers.semantic).toBe('part');
    expect(sem({ nanomindUsed: true, compileSetTruncated: false, integrityStatus: 'CLEAN', artifactsFailed: 1 }).layers.semantic).toBe('part');
    expect(sem({ nanomindUsed: true, compileSetTruncated: false, integrityStatus: 'CLEAN', artifactsFailed: 0 }).layers.semantic).toBe('full');
    expect(sem({ nanomindUsed: false, compileSetTruncated: false, integrityStatus: 'SKIPPED' }, true).layers.semantic).toBe('off');
    expect(sem({ nanomindUsed: true, compileSetTruncated: false, integrityStatus: 'DEGRADE' }).semanticIntegrity).toBe('DEGRADE');
  });

  it('the static and structural layers are read off the scan', () => {
    const cov = ranClean.result.coverage;
    const withCoverage = (coverage: object) => scanModeOf({ asked, ...ranClean, result: { ...ranClean.result, coverage } });
    expect(withCoverage({ ...cov, unreadableInputs: { count: 1 } }).layers.static).toBe('part');
    expect(withCoverage({ ...cov, executions: [{ method: 'checkA', completed: false, error: 'x' }] }).layers.static).toBe('part');
    expect(withCoverage({ ...cov, executions: [{ method: 'checkA', completed: false }] }).layers.static).toBe('part');
    expect(withCoverage({ ...cov, truncations: [{ layer: 'nemo-source', cap: 1, prefixes: ['NEMO'], reason: 'r' }] }).layers.static).toBe('part');
    expect(withCoverage({ ...cov, decode: { haltedAtBound: true } }).layers.static).toBe('part');
    // No coverage record at all is not a statement that everything ran.
    expect(scanModeOf({ asked, ...ranClean, result: { findings: [], projectType: 'library' } }).layers.static).toBe('part');
    const skipped = withCoverage({ ...cov, executions: [{ method: 'checkB', completed: false, skipReason: 'depth' }, { method: 'checkA', completed: true }] });
    expect(skipped.layers.static).toBe('full');
    expect(skipped.checksLeftOut).toEqual(['checkB']);
    const structuralFailed = scanModeOf({ asked, ...ranClean, passesFailed: ['structural'] }).layers;
    expect([structuralFailed.structural, structuralFailed.static]).toEqual(['none', 'full']);
    expect(scanModeOf({ asked, ...ranClean, passesFailed: ['context-lifecycle'] }).layers.static).toBe('part');
    expect(scanModeOf({ asked: { ...asked, scanDepth: 'quick' }, ...ranClean }).layers.structural).toBe('off');
  });

  it('secure --deep with no key, after a scan whose deep layer ran: no gone line, no outcomes key, the same exit code', () => {
    const dir = fixture();
    // A file the deep layer would be sent, so a run with no key has something it did not analyze.
    writeFileSync(path.join(dir, 'CLAUDE.md'), '# Agent\nYou are a helper.\n');
    const home = tempDir('hma-outcomes-home-');
    const store = storeOf(dir, home);
    const keyless = { ANTHROPIC_API_KEY: '' };
    const first = secure(dir, home, ['--json', '--deep'], keyless);
    expect(parse(first.stdout).findings.some((f: any) => f.checkId === 'SEM-LLM-NOT-ANALYZED')).toBe(true);
    // The snapshot an earlier scan with a key would have left: the deep layer
    // ran in full and reported one finding on a file that is still there.
    const snap = JSON.parse(readFileSync(store.findingsSnapshotPath, 'utf8'));
    expect(snap.mode.layers).toEqual({ static: 'full', structural: 'full', semantic: 'off', deep: 'none' });
    snap.mode.layers.deep = 'full';
    snap.findings.push({ checkId: 'SEM-LLM-001', file: 'settings.json', line: 2, place: 1, suppressed: false });
    writeFileSync(store.findingsSnapshotPath, JSON.stringify(snap));

    const second = secure(dir, home, ['--json', '--deep'], keyless);
    expect(second.status).toBe(first.status);
    expect(parse(second.stdout)).not.toHaveProperty('outcomes');
    expect(gone(store.outcomesPath)).toEqual([]);
    expect(existsSync(store.outcomesPath)).toBe(false);

    // Two scans in which the same layers ran are compared: nothing changed, nothing is gone.
    const third = parse(secure(dir, home, ['--json', '--deep'], keyless).stdout);
    expect(third.outcomes).toMatchObject({ gone: 0, file_gone: 0, new: 0 });
    expect(third.outcomes.still_there).toBeGreaterThan(0);
    expect(gone(store.outcomesPath)).toEqual([]);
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
    // When two scans are compared, as the code decides it: by what ran, not by what was asked.
    const said = section.join(' ').replace(/\s+/g, ' ');
    expect(said).toContain('the same layers (static, structural, semantic, deep) run in full');
    expect(said).toContain('A --deep scan with no key, or a scan whose semantic pass did not run, is not compared');
    expect(said).not.toContain('when they ran the same checks (same');
  });
});

// A scan can stop listing a finding at its earlier place with nothing
// repaired there. Each way it can has its own answer, and none is `gone`.
describe('a finding that the later scan lists elsewhere, with nothing repaired', { timeout: 600_000 }, () => {
  /** The fixture with two files of loose mode, which one finding of PERM-001 names together. */
  function twoLooseFiles(): string {
    const dir = fixture();
    for (const [name, text] of [['.env', 'REGION=eu\n'], ['secrets.json', '{"region":"eu"}\n']] as const) {
      writeFileSync(path.join(dir, name), text, { mode: 0o644 });
      chmodSync(path.join(dir, name), 0o644);
    }
    return dir;
  }
  const permOf = (doc: any): any[] => doc.findings.filter((f: any) => f.checkId === 'PERM-001');
  const permLines = (all: any[]): any[] => all.filter((l) => l.checkId === 'PERM-001');

  describe('the file it is listed under is newly listed in the ignore file, then the entry is removed', () => {
    let named: string;
    let other: string;
    let firstDoc: any;
    let secondDoc: any;
    let thirdDoc: any;
    let secondLines: any[];
    let thirdLines: any[];
    let snapshotAfterSecond: FindingsSnapshot;
    let exits: Array<number | null>;
    let exitsWithoutRecord: Array<number | null>;

    beforeAll(() => {
      const dir = twoLooseFiles();
      const home = tempDir('hma-outcomes-home-');
      const store = storeOf(dir, home);
      const first = secure(dir, home, ['--json']);
      firstDoc = parse(first.stdout);
      named = permOf(firstDoc)[0].file;
      other = named === '.env' ? 'secrets.json' : '.env';
      writeFileSync(path.join(dir, '.hmaignore'), `${named}\n`);
      const second = secure(dir, home, ['--json']);
      secondDoc = parse(second.stdout);
      secondLines = readLines(store.outcomesPath);
      snapshotAfterSecond = JSON.parse(readFileSync(store.findingsSnapshotPath, 'utf8'));
      rmSync(path.join(dir, '.hmaignore'));
      const third = secure(dir, home, ['--json']);
      thirdDoc = parse(third.stdout);
      thirdLines = readLines(store.outcomesPath).slice(secondLines.length);
      exits = [first.status, second.status, third.status];

      // The same three scans of the same tree with the record turned off.
      const plain = twoLooseFiles();
      const plainHome = tempDir('hma-outcomes-home-');
      const a = secure(plain, plainHome, ['--json', '--no-outcomes']);
      writeFileSync(path.join(plain, '.hmaignore'), `${named}\n`);
      const b = secure(plain, plainHome, ['--json', '--no-outcomes']);
      rmSync(path.join(plain, '.hmaignore'));
      const c = secure(plain, plainHome, ['--json', '--no-outcomes']);
      exitsWithoutRecord = [a.status, b.status, c.status];
    });

    it('the first scan lists one finding that names both files, so the rest measures something', () => {
      expect(permOf(firstDoc)).toHaveLength(1);
      expect([...permOf(firstDoc)[0].details.files].sort()).toEqual(['.env', 'secrets.json']);
      expect(['.env', 'secrets.json']).toContain(named);
    });

    it('the second scan lists the finding under the other file', () => {
      expect(permOf(secondDoc).map((f) => f.file)).toEqual([other]);
    });

    it('the earlier finding is recorded as suppressed with the channel, and not as gone', () => {
      const ofPerm = permLines(secondLines);
      expect(ofPerm.map((l) => [l.file, l.outcome, l.suppressedBy])).toEqual([[named, 'suppressed', 'hmaignore-path']]);
      // Nothing was repaired between the two scans: no line of any check says gone.
      expect(secondLines.filter((l) => l.outcome === 'gone')).toEqual([]);
      expect(secondDoc.outcomes.gone).toBe(0);
      expect(secondDoc.outcomes.suppressed).toBe(secondLines.filter((l) => l.outcome === 'suppressed').length);
      expect(secondDoc.outcomes.suppressed).toBeGreaterThanOrEqual(1);
    });

    it('the listing under the other file is counted as new, as the help text says', () => {
      expect(secondDoc.outcomes.new).toBe(1);
      expect(snapshotAfterSecond.findings.filter((e) => e.checkId === 'PERM-001').map((e) => [e.file, e.suppressed])).toEqual([[other, false]]);
    });

    it('with the entry removed the finding is listed under the first file again, and the earlier one is still_there, not gone and not new', () => {
      expect(permOf(thirdDoc).map((f) => f.file)).toEqual([named]);
      expect(permLines(thirdLines).map((l) => [l.file, l.outcome])).toEqual([[other, 'still_there']]);
      expect(thirdLines.filter((l) => l.outcome === 'gone')).toEqual([]);
      expect(thirdDoc.outcomes).toMatchObject({ gone: 0, new: 0 });
    });

    it('no line holds a key the record did not have before', () => {
      for (const l of [...secondLines, ...thirdLines]) {
        for (const k of Object.keys(l)) {
          expect(['checkId', 'file', 'line', 'place', 'earlierScanAt', 'scanAt', 'toolVersion', 'outcome', 'suppressedBy', 'verdict']).toContain(k);
        }
      }
      for (const e of snapshotAfterSecond.findings) {
        for (const k of Object.keys(e)) expect(['checkId', 'file', 'line', 'place', 'suppressed', 'suppressedBy']).toContain(k);
      }
    });

    it('the three scans exit with the codes the same scans give with the record turned off', () => {
      expect(exits).toEqual(exitsWithoutRecord);
    });
  });

  it('the file it is not listed under is newly listed: the finding stays where it was and is still_there', () => {
    const dir = twoLooseFiles();
    const home = tempDir('hma-outcomes-home-');
    const store = storeOf(dir, home);
    const named = permOf(parse(secure(dir, home, ['--json']).stdout))[0].file;
    const other = named === '.env' ? 'secrets.json' : '.env';
    writeFileSync(path.join(dir, '.hmaignore'), `${other}\n`);
    const doc = parse(secure(dir, home, ['--json']).stdout);
    const all = readLines(store.outcomesPath);
    expect(permLines(all).map((l) => [l.file, l.outcome])).toEqual([[named, 'still_there']]);
    expect(all.filter((l) => l.outcome === 'gone')).toEqual([]);
    expect(doc.outcomes.gone).toBe(0);
  });

  it('a second file joins the finding and it is listed under that one: the earlier finding is still_there', () => {
    // Which of the two the check lists a pair under is read off a scan of both.
    const both = twoLooseFiles();
    const named = permOf(parse(secure(both, tempDir('hma-outcomes-home-'), ['--json', '--no-outcomes']).stdout))[0].file;
    const other = named === '.env' ? 'secrets.json' : '.env';

    const dir = twoLooseFiles();
    const held = readFileSync(path.join(dir, named), 'utf8');
    rmSync(path.join(dir, named));
    const home = tempDir('hma-outcomes-home-');
    const store = storeOf(dir, home);
    expect(permOf(parse(secure(dir, home, ['--json']).stdout)).map((f) => f.file)).toEqual([other]);
    writeFileSync(path.join(dir, named), held, { mode: 0o644 });
    chmodSync(path.join(dir, named), 0o644);
    const doc = parse(secure(dir, home, ['--json']).stdout);
    expect(permOf(doc).map((f) => f.file)).toEqual([named]);
    const all = readLines(store.outcomesPath);
    expect(permLines(all).map((l) => [l.file, l.outcome])).toEqual([[other, 'still_there']]);
    expect(all.filter((l) => l.outcome === 'gone')).toEqual([]);
    expect(doc.outcomes.gone).toBe(0);
  });

  it('a repair of the file it is listed under is still one gone line: the rules above take no real one away', () => {
    const dir = twoLooseFiles();
    const home = tempDir('hma-outcomes-home-');
    const store = storeOf(dir, home);
    const named = permOf(parse(secure(dir, home, ['--json']).stdout))[0].file;
    chmodSync(path.join(dir, named), 0o600);
    const doc = parse(secure(dir, home, ['--json']).stdout);
    const all = readLines(store.outcomesPath);
    expect(permLines(all).map((l) => [l.file, l.outcome])).toEqual([[named, 'gone']]);
    expect(doc.outcomes.gone).toBe(1);
  });
});

describe('what is asked before an earlier finding is called gone', () => {
  const mode: ScanMode = {
    scanDepth: 'standard', staticOnly: false, deep: false, includeDist: false, projectType: 'library',
    layers: { static: 'full', structural: 'full', semantic: 'full', deep: 'off' }, checksLeftOut: [], semanticIntegrity: 'CLEAN',
  };
  const meta = { scanAt: '2026-01-02T00:00:00.000Z', toolVersion: '9.9.9', mode };
  const earlierMeta = { ...meta, scanAt: '2026-01-01T00:00:00.000Z' };
  const listed = (covered: string[]) => (at: { file: string }) => (covered.includes(at.file) ? 'hmaignore-path' : undefined);

  it('a path entry that now covers the file gives suppressed with the channel, whatever file the finding names now', () => {
    const earlier = buildSnapshot([{ checkId: 'A-1', file: 'x' }, { checkId: 'B-1', file: 'x' }, { checkId: 'A-1', file: 'z' }], earlierMeta);
    const { lines, summary } = compareWithEarlier(earlier, [{ checkId: 'A-1', file: 'y' }], {
      ...meta, fileExists: () => true, pathSetAsideBy: listed(['x']),
    });
    expect(lines.map((l) => [l.checkId, l.file, l.outcome, l.suppressedBy])).toEqual([
      ['A-1', 'x', 'suppressed', 'hmaignore-path'],
      ['A-1', 'z', 'gone', undefined],
      ['B-1', 'x', 'suppressed', 'hmaignore-path'],
    ]);
    expect(summary).toMatchObject({ suppressed: 2, gone: 1, still_there: 0, new: 1 });
  });

  it('a file that is gone is file_gone though a path entry covers it, and a finding still at its place is not asked about', () => {
    const asked: string[] = [];
    const earlier = buildSnapshot([{ checkId: 'A-1', file: 'x' }, { checkId: 'A-1', file: 'y' }], earlierMeta);
    const { lines } = compareWithEarlier(earlier, [{ checkId: 'A-1', file: 'y' }], {
      ...meta,
      fileExists: (file) => file !== 'x',
      pathSetAsideBy: (at) => { asked.push(at.file); return 'hmaignore-path'; },
    });
    expect(lines.map((l) => [l.file, l.outcome, l.suppressedBy])).toEqual([['x', 'file_gone', undefined], ['y', 'still_there', undefined]]);
    expect(asked).toEqual([]);
  });

  it('a finding listed under another file that still names the earlier file gives what that finding is, and is not counted as new', () => {
    const earlier = buildSnapshot([{ checkId: 'A-1', file: 'y' }], earlierMeta);
    const cases: Array<[object, string, string | undefined]> = [
      [{}, 'still_there', undefined],
      [{ suppressedBy: 'ignore-flag' }, 'suppressed', 'ignore-flag'],
      [{ fixedByTool: true }, 'fixed_by_tool', undefined],
    ];
    for (const [state, outcome, channel] of cases) {
      const { lines, summary } = compareWithEarlier(earlier, [{ checkId: 'A-1', file: 'x', covers: ['x', 'y'], ...state }], { ...meta, fileExists: () => true });
      expect(lines.map((l) => [l.file, l.outcome, l.suppressedBy])).toEqual([['y', outcome, channel]]);
      expect(summary).toMatchObject({ gone: 0, new: 0 });
    }
    // A finding of another check that names the file answers nothing.
    const otherCheck = compareWithEarlier(earlier, [{ checkId: 'B-1', file: 'x', covers: ['x', 'y'] }], { ...meta, fileExists: () => true });
    expect(otherCheck.summary).toMatchObject({ gone: 1, new: 1 });
  });

  it('the files a finding names never hide a finding that left its own file', () => {
    const earlier = buildSnapshot([{ checkId: 'A-1', file: 'x', line: 3 }, { checkId: 'A-1', file: 'x', line: 9 }], earlierMeta);
    const { summary } = compareWithEarlier(earlier, [{ checkId: 'A-1', file: 'x', line: 3, covers: ['x', 'y'] }], { ...meta, fileExists: () => true });
    expect(summary).toMatchObject({ still_there: 1, gone: 1, new: 0 });
  });

  it('a check this run wrote a fix for, and still reports elsewhere, gives fixed_by_tool for the earlier place, and other checks are untouched', () => {
    const earlier = buildSnapshot([{ checkId: 'A-1', file: 'x' }, { checkId: 'B-1', file: 'x' }], earlierMeta);
    const { lines, summary } = compareWithEarlier(earlier, [{ checkId: 'A-1', file: 'y', fixUnconfirmed: true }], { ...meta, fileExists: () => true });
    expect(lines.map((l) => [l.checkId, l.outcome])).toEqual([['A-1', 'fixed_by_tool'], ['B-1', 'gone']]);
    expect(summary).toMatchObject({ fixed_by_tool: 1, gone: 1, new: 1 });
    // Still at its place, it is still there: the fix was not confirmed.
    const same = compareWithEarlier(earlier, [{ checkId: 'A-1', file: 'x', fixUnconfirmed: true }, { checkId: 'B-1', file: 'x' }], { ...meta, fileExists: () => true });
    expect(same.lines.map((l) => l.outcome)).toEqual(['still_there', 'still_there']);
  });

  it('what the comparison reads of a finding beyond its identity is written to neither file', () => {
    const snapshot = buildSnapshot([{ checkId: 'A-1', file: 'x', covers: ['x', 'y'], fixUnconfirmed: true }], meta);
    expect(snapshot.findings).toEqual([{ checkId: 'A-1', file: 'x', place: 1, suppressed: false }]);
    const { lines } = compareWithEarlier(buildSnapshot([{ checkId: 'A-1', file: 'y' }], earlierMeta), [{ checkId: 'A-1', file: 'x', covers: ['x', 'y'] }], { ...meta, fileExists: () => true });
    expect(Object.keys(lines[0]).sort()).toEqual(['checkId', 'earlierScanAt', 'file', 'outcome', 'place', 'scanAt', 'toolVersion']);
  });

  it('two scans made by two versions of the tool are not compared, and the snapshot is still replaced', () => {
    const earlier = buildSnapshot([{ checkId: 'A-1', file: 'x' }], { ...earlierMeta, toolVersion: '9.9.8' });
    expect(compareWithEarlier(earlier, [], { ...meta, fileExists: () => true })).toEqual({ lines: [] });

    const root = realpathSync.native(tempDir('hma-outcomes-unit-'));
    const store = { findingsSnapshotPath: path.join(root, 'snapshot.json'), outcomesPath: path.join(root, 'lines.jsonl'), ensure: () => undefined };
    writeSnapshot(store.findingsSnapshotPath, earlier);
    const summary = recordOutcomes({ store, scannedDir: root, current: [], ...meta });
    expect(summary).toBeUndefined();
    expect(existsSync(store.outcomesPath)).toBe(false);
    expect(readSnapshot(store.findingsSnapshotPath)).toMatchObject({ toolVersion: '9.9.9', findings: [] });
    // The next scan by the same version is compared.
    writeSnapshot(store.findingsSnapshotPath, buildSnapshot([{ checkId: 'A-1', file: 'x' }], earlierMeta));
    expect(recordOutcomes({ store, scannedDir: root, current: [], ...meta })).toMatchObject({ file_gone: 1 });
  });

  it('the scanner answers for a path entry of the ignore file and for no other rule', async () => {
    const dir = realpathSync.native(tempDir('hma-outcomes-rules-'));
    const scanner = new HardeningScanner();
    // Before any rule is read, and with no ignore file, nothing is set aside.
    expect(scanner.pathSetAsideBy({ checkId: 'PERM-001', file: '.env' })).toBeUndefined();
    await scanner.reapplyIgnoreFilters([], dir, 'library');
    expect(scanner.pathSetAsideBy({ checkId: 'PERM-001', file: '.env' })).toBeUndefined();

    writeFileSync(path.join(dir, '.hmaignore'), '.env\nsvc/\nsrc/a.ts:IO-004 # read by hand\n!CRED-001\n');
    await scanner.reapplyIgnoreFilters([], dir, 'library');
    expect(scanner.pathSetAsideBy({ checkId: 'PERM-001', file: '.env' })).toBe('hmaignore-path');
    expect(scanner.pathSetAsideBy({ checkId: 'CRED-001', file: 'svc/config.json' })).toBe('hmaignore-path');
    expect(scanner.pathSetAsideBy({ checkId: 'IO-004', file: 'src/a.ts' })).toBe('hmaignore-path-check');
    // Another check in that file, another file, and a check id rule: not a path entry.
    expect(scanner.pathSetAsideBy({ checkId: 'IO-005', file: 'src/a.ts' })).toBeUndefined();
    expect(scanner.pathSetAsideBy({ checkId: 'PERM-001', file: 'secrets.json' })).toBeUndefined();
    expect(scanner.pathSetAsideBy({ checkId: 'CRED-001', file: 'config.yaml' })).toBeUndefined();
    // The setting is named as the setting.
    await scanner.reapplyIgnoreFilters([], dir, 'library', ['vendor']);
    expect(scanner.pathSetAsideBy({ checkId: 'CRED-001', file: 'vendor/x.js' })).toBe('ignorePaths');

    // The answer follows the rules of the last call: with the file gone, none.
    rmSync(path.join(dir, '.hmaignore'));
    await scanner.reapplyIgnoreFilters([], dir, 'library');
    expect(scanner.pathSetAsideBy({ checkId: 'PERM-001', file: '.env' })).toBeUndefined();
  });
});

describe('the help text on when a line says gone', () => {
  it('secure --help states each rule the comparison follows before it says gone', () => {
    const r = spawnSync(process.execPath, [BUILT_CLI, 'secure', '--help'], { encoding: 'utf8', timeout: 60_000 });
    const from = r.stdout.indexOf('What became of earlier findings');
    const section = r.stdout.slice(from, r.stdout.indexOf('Backups (--fix):')).split('\n');
    expect(from).toBeGreaterThan(-1);
    for (const line of section) expect(line.length, `wider than 80 columns: ${line}`).toBeLessThanOrEqual(80);
    const said = section.join(' ').replace(/\s+/g, ' ');
    for (const rule of [
      'A line says gone only when none of these holds.',
      'Two scans made by two versions of the tool are not compared.',
      'An earlier finding whose file a path entry of the ignore file now covers is suppressed, with the channel, whether or not its cause is still in the file',
      'a finding that names several files is then listed under another of them and counted as new there',
      'An earlier finding whose file a finding of the same check still names, listed under another file, is what that finding is.',
      'When --fix wrote for a check and the scan after it still reports the check, an earlier finding of that check no longer listed at its place is fixed_by_tool.',
    ]) expect(said).toContain(rule);
  });
});
