/**
 * Shell files are read beside the semantic layer's 200-file cap, not inside it.
 *
 * The semantic layer compiles at most 200 files per scan, the first 200 the
 * walk meets. `.sh` joined `SECURITY_RELEVANT_EXTENSIONS` after that cap was
 * already deciding which files a large tree gets read, and the cap's 200
 * places go to the files they went to before: `BESIDE_CAP_EXTENSIONS` collects
 * shell files beside the capped set. This file holds that to three
 * statements, each measured twice on one tree: once before any shell file is
 * written into it and once after.
 *
 *   1. Below the cap, the files compiled before are all compiled after,
 *      with the same findings at the same severity, however many shell files
 *      were added, and every shell file is compiled as well.
 *   2. At the cap, the 200 files the cap admits are the same 200, in the same
 *      order, with the same findings at the same severity.
 *   3. The analyst sweep's candidate list is the same list in both.
 *
 * Neither fixture depends on the order `readdir` returns. Below the cap every
 * eligible file is compiled whatever the order, and the lists are compared
 * sorted. At the cap, the shell files are written only into directories that
 * hold nothing else, so the directory that fills the cap is listed unchanged.
 *
 * Every random value comes from one seeded generator, and the seed is printed.
 * No line of this file holds a whole token: each is a prefix joined in code to
 * characters drawn at run time.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  BESIDE_CAP_EXTENSIONS,
  SECURITY_RELEVANT_EXTENSIONS,
  runNanoMindScan,
} from '../../src/nanomind-core/scanner-bridge';

/** `MAX_FILES_PER_SCAN` in the scanner bridge. Authored here, not imported. */
const CAP = 200;

const SEED = randomBytes(4).readUInt32LE(0);
console.log(`credential-scan-shell-beside-cap: seed ${SEED}`);

/** mulberry32: a small seeded generator, so a run can be repeated from its seed. */
function generator(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const next = generator(SEED);
const hex = (length: number): string =>
  Array.from({ length }, () => Math.floor(next() * 16).toString(16)).join('');
const between = (low: number, high: number): number => low + Math.floor(next() * (high - low + 1));

const jsWithCredential = (): string =>
  `const LEAKED = "${['sk-ant-', 'api03-'].join('')}${hex(64)}";\n`;
const shWithCredential = (): string =>
  `export GITHUB_TOKEN="${['ghp', '_'].join('')}${hex(36)}"\n`;

type Scan = Awaited<ReturnType<typeof runNanoMindScan>>;

/** `path type provenance` of every sweep candidate, in the order the scan gives. */
const candidates = (scan: Scan): string[] =>
  scan.coverageCandidates.map(c => `${c.path} ${c.artifactType} ${c.provenance}`);

/** `file line checkId severity` of every failed finding outside shell files, sorted. */
const findingsOutsideShell = (scan: Scan): string[] =>
  scan.mergedFindings
    .filter(f => !f.passed && typeof f.file === 'string' && !f.file.endsWith('.sh'))
    .map(f => `${f.file} ${f.line ?? ''} ${f.checkId} ${f.severity}`)
    .sort();

/** Shell files that carry a failed credential finding. */
const shellFilesReported = (scan: Scan): Set<string> =>
  new Set(
    scan.mergedFindings
      .filter(f => !f.passed && typeof f.file === 'string' && f.file.endsWith('.sh'))
      .filter(f => f.checkId.startsWith('AST-CRED'))
      .map(f => f.file as string),
  );

describe('the contract of the extensions read beside the cap', () => {
  it('reads .sh beside the cap, and every such extension is in the security-relevant set', () => {
    expect(BESIDE_CAP_EXTENSIONS.has('.sh')).toBe(true);
    for (const ext of BESIDE_CAP_EXTENSIONS) {
      expect(SECURITY_RELEVANT_EXTENSIONS.has(ext), `${ext} is read beside the cap but is not in the set`).toBe(true);
    }
  });
});

describe('below the cap, shell files leave every file read before in place', () => {
  const LEGACY = 150;
  const DIRS = ['', 'src', join('src', 'lib'), 'scripts'];
  let dir: string;
  let before: Scan;
  let after: Scan;
  const legacyFiles: string[] = [];
  const shellFiles: string[] = [];

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), 'hma-sh-below-cap-'));
    for (const d of DIRS) mkdirSync(join(dir, d), { recursive: true });
    for (let i = 0; i < LEGACY; i++) {
      const rel = join(DIRS[i % DIRS.length], `mod-${String(i).padStart(3, '0')}.js`);
      writeFileSync(join(dir, rel), jsWithCredential());
      legacyFiles.push(rel);
    }
    // A name the `.env` rule admitted to the capped set before `.sh` was an
    // extension of the set. It keeps that place.
    writeFileSync(join(dir, '.env.sh'), shWithCredential());
    // A sweep-only directory, with a file its list already held.
    mkdirSync(join(dir, '.github', 'workflows'), { recursive: true });
    writeFileSync(join(dir, '.github', 'workflows', 'ci.yml'), 'name: ci\non: push\n');

    before = await runNanoMindScan(dir, []);

    // More shell files than the cap has slots, spread over the same
    // directories, with names that sort before, between and after `mod-*`.
    const count = between(CAP + 20, CAP + 120);
    for (let i = 0; i < count; i++) {
      const lead = ['aa', 'mod-', 'zz'][i % 3];
      const rel = join(DIRS[between(0, DIRS.length - 1)], `${lead}${hex(6)}-${i}.sh`);
      writeFileSync(join(dir, rel), shWithCredential());
      shellFiles.push(rel);
    }
    writeFileSync(join(dir, '.github', 'workflows', `step-${hex(6)}.sh`), shWithCredential());

    after = await runNanoMindScan(dir, []);
  }, 600_000);

  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  it('reads every file below the cap before any shell file exists (vacuity guard)', () => {
    expect(before.compileSetTruncated).toBe(false);
    const paths = new Set(before.coverageCandidates.map(c => c.path));
    for (const rel of legacyFiles) expect(paths.has(rel), `${rel} (seed ${SEED})`).toBe(true);
    expect(paths.has('.env.sh'), `.env.sh (seed ${SEED})`).toBe(true);
    // One credential finding for each file, so "the same findings" below
    // compares a full list and not two empty ones.
    expect(findingsOutsideShell(before).length).toBeGreaterThanOrEqual(LEGACY);
  });

  it('keeps the same sweep candidates once more shell files than the cap are added', () => {
    expect(shellFiles.length).toBeGreaterThan(CAP);
    expect(candidates(after).sort(), `seed ${SEED}`).toEqual(candidates(before).sort());
  });

  it('keeps every finding outside shell files, at the same severity', () => {
    expect(findingsOutsideShell(after), `seed ${SEED}`).toEqual(findingsOutsideShell(before));
  });

  it('does not report the compile set as capped', () => {
    expect(after.compileSetTruncated).toBe(false);
  });

  it('reports the credential in every shell file added, though they outnumber the cap', () => {
    const reported = shellFilesReported(after);
    const missing = shellFiles.filter(rel => !reported.has(rel));
    expect(missing, `shell files with no credential finding (seed ${SEED})`).toEqual([]);
    expect(after.compiledArtifacts).toBeGreaterThanOrEqual(LEGACY + shellFiles.length);
  });

  it('still reports the credential in .env.sh, which the cap admitted before', () => {
    expect(shellFilesReported(before).has('.env.sh')).toBe(true);
    expect(shellFilesReported(after).has('.env.sh')).toBe(true);
  });
});

describe('at the cap, shell files leave the 200 admitted files in place', () => {
  const LEGACY = CAP + 30;
  let dir: string;
  let before: Scan;
  let after: Scan;

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), 'hma-sh-at-cap-'));
    mkdirSync(join(dir, 'src'), { recursive: true });
    for (let i = 0; i < LEGACY; i++) {
      writeFileSync(join(dir, 'src', `mod-${String(i).padStart(3, '0')}.js`), jsWithCredential());
    }

    before = await runNanoMindScan(dir, []);

    // Shell files only in directories of their own, one named to sort before
    // `src` and one after, so `src` is listed exactly as it was.
    for (const own of ['aa-scripts', 'zz-scripts']) {
      mkdirSync(join(dir, own), { recursive: true });
      const count = between(CAP + 1, CAP + 60);
      for (let i = 0; i < count; i++) {
        writeFileSync(join(dir, own, `step-${hex(6)}-${i}.sh`), shWithCredential());
      }
    }

    after = await runNanoMindScan(dir, []);
  }, 600_000);

  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  it('fills the cap before any shell file exists (vacuity guard)', () => {
    expect(before.compileSetTruncated).toBe(true);
    expect(before.coverageCandidates.length).toBe(CAP);
    expect(findingsOutsideShell(before).length).toBeGreaterThanOrEqual(CAP);
  });

  it('admits the same 200 files in the same order', () => {
    expect(candidates(after), `seed ${SEED}`).toEqual(candidates(before));
  });

  it('keeps every finding outside shell files, at the same severity', () => {
    expect(findingsOutsideShell(after), `seed ${SEED}`).toEqual(findingsOutsideShell(before));
  });

  it('still reports the compile set as capped', () => {
    expect(after.compileSetTruncated).toBe(true);
  });
});
