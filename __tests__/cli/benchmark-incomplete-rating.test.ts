/**
 * `secure -b oasb-1`: Certified, Compliant and Passing need every control in
 * the assessed scope verified.
 *
 * The compliance figure is passed / (passed + failed), so an unverified
 * control is outside it, and the rating ladder read that figure alone. A
 * four-file tree at `-l L3` read `Passing (L3 not assessed)` at 92% (11/12)
 * with 34 controls unverified and exited 0; a one-file tree at `-l L1
 * --scan-depth quick` read `Certified`. A passing word now needs
 * `unverified === 0` at the assessed level; otherwise the rating is
 * `Incomplete`, which is in the set of ratings the run exits 1 on. The
 * figure's formula is unchanged.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFreshIfPresent, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { calculateRating, FAILING_RATINGS, PASSING_RATINGS } from '../../src/benchmarks/oasb-1';
import { generateBenchmarkReport } from '../../src/benchmarks/benchmark-report';

beforeAll(assertDistFreshIfPresent);

let root: string;
let home: string;
let empty: string;
let four: string;
let oneFile: string;

function run(args: string[]) {
  const res = spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf-8',
    timeout: 240_000,
    env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: home },
  });
  return { status: res.status, stdout: res.stdout ?? '', stderr: res.stderr ?? '', out: `${res.stdout ?? ''}${res.stderr ?? ''}` };
}

function parseJson(stdout: string): any {
  return JSON.parse(stdout.slice(stdout.indexOf('{')));
}

const PASSING_WORD = /Rating: (Certified|Compliant|Passing)\b/;

beforeAll(() => {
  root = tempDir('hma-incomplete-');
  home = tempDir('hma-incomplete-home-');
  empty = path.join(root, 'empty');
  fs.mkdirSync(empty);
  // Four files, every control a check can settle on them measured and all
  // but 9.4 passing: the ladder alone reads Passing at L3.
  four = path.join(root, 'four');
  fs.mkdirSync(four);
  fs.writeFileSync(path.join(four, 'package.json'), '{"name":"four","version":"1.0.0","dependencies":{}}\n');
  fs.writeFileSync(path.join(four, 'package-lock.json'), '{"name":"four","lockfileVersion":3,"packages":{}}\n');
  fs.writeFileSync(path.join(four, '.gitignore'), 'node_modules\n.env\n');
  fs.writeFileSync(path.join(four, 'index.js'), 'console.log("hi");\n');
  oneFile = path.join(root, 'one-file');
  fs.mkdirSync(oneFile);
  fs.writeFileSync(path.join(oneFile, '.gitignore'), 'node_modules\n');
});

afterAll(() => {
  try { fs.rmSync(root, { recursive: true, force: true }); } catch { /* best effort */ }
});

describe('calculateRating: a passing word needs every control in scope verified', () => {
  it('Certified, Compliant and Passing become Incomplete when a control is unverified', () => {
    expect(calculateRating(100, null, null, 'L1', 1)).toBe('Incomplete');
    expect(calculateRating(90, null, null, 'L1', 3)).toBe('Incomplete');
    expect(calculateRating(100, 100, null, 'L2', 1)).toBe('Incomplete');
    expect(calculateRating(100, 90, null, 'L2', 1)).toBe('Incomplete');
    expect(calculateRating(100, null, null, 'L2', 1)).toBe('Incomplete');
    expect(calculateRating(100, 100, 100, 'L3', 1)).toBe('Incomplete');
    expect(calculateRating(100, 100, null, 'L3', 2)).toBe('Incomplete');
    expect(calculateRating(92, null, null, 'L3', 34)).toBe('Incomplete');
  });

  it('with no unverified control the ladder awards its word as before', () => {
    expect(calculateRating(100, null, null, 'L1', 0)).toBe('Certified');
    expect(calculateRating(100, 90, null, 'L2', 0)).toBe('Compliant');
    expect(calculateRating(90, null, null, 'L1', 0)).toBe('Passing');
  });

  it('a failing word and Not Assessed are kept whatever is unverified', () => {
    expect(calculateRating(75, null, null, 'L1', 5)).toBe('Needs Improvement');
    expect(calculateRating(50, null, null, 'L3', 5)).toBe('Not Passing');
    expect(calculateRating(null, null, null, 'L3', 5)).toBe('Not Assessed');
  });

  it('Incomplete exits 1 and is not a passing word', () => {
    expect(FAILING_RATINGS.has('Incomplete')).toBe(true);
    expect(PASSING_RATINGS.has('Incomplete')).toBe(false);
    for (const word of PASSING_RATINGS) expect(FAILING_RATINGS.has(word)).toBe(false);
  });

  it('generateBenchmarkReport passes its unverified count: no finding at all is never a passing word', () => {
    for (const level of ['L1', 'L2', 'L3'] as const) {
      const r = generateBenchmarkReport([], level);
      expect(r.unverifiedControls).toBeGreaterThan(0);
      expect(PASSING_RATINGS.has(r.rating)).toBe(false);
    }
  });
});

describe('secure -b oasb-1: no passing rating while a control is unverified', { timeout: 300_000 }, () => {
  it('empty directory at -l L3 --scan-depth quick: no passing rating, exit nonzero', () => {
    const text = run(['secure', empty, '-b', 'oasb-1', '-l', 'L3', '--scan-depth', 'quick', '--no-machine-posture']);
    expect(text.out).not.toMatch(PASSING_WORD);
    expect(text.out).not.toMatch(/Compliance: 100%/);
    expect(text.status).not.toBe(0);
    const json = run(['secure', empty, '-b', 'oasb-1', '-l', 'L3', '--scan-depth', 'quick', '--no-machine-posture', '--format', 'json']);
    const body = parseJson(json.stdout);
    expect(PASSING_RATINGS.has(body.rating)).toBe(false);
    expect(body.compliance).not.toBe(100);
    expect(json.status).not.toBe(0);
  });

  it('four-file tree at default depth -l L3: Incomplete, exit 1, figure unchanged', () => {
    const text = run(['secure', four, '-b', 'oasb-1', '-l', 'L3', '--no-machine-posture']);
    expect(text.out).not.toMatch(PASSING_WORD);
    expect(text.stdout).toContain('Rating: Incomplete');
    expect(text.stderr).toMatch(/Benchmark rating is Incomplete: \d+ controls at L3 are unverified/);
    expect(text.status).toBe(1);

    const json = run(['secure', four, '-b', 'oasb-1', '-l', 'L3', '--no-machine-posture', '--format', 'json']);
    const body = parseJson(json.stdout);
    expect(body.rating).toBe('Incomplete');
    expect(body.unverifiedControls).toBeGreaterThan(0);
    // passed / (passed + failed), unchanged.
    expect(body.compliance).toBe(Math.round((body.passedControls / (body.passedControls + body.failedControls)) * 100));
    expect(json.status).toBe(1);
  });

  it('four-file tree at -l L1 and -l L2: no passing rating while controls at the level are unverified', () => {
    for (const level of ['L1', 'L2']) {
      const res = run(['secure', four, '-b', 'oasb-1', '-l', level, '--no-machine-posture', '--format', 'json']);
      const body = parseJson(res.stdout);
      expect(body.unverifiedControls, level).toBeGreaterThan(0);
      expect(PASSING_RATINGS.has(body.rating), `${level}: ${body.rating}`).toBe(false);
      expect(res.status, level).toBe(1);
    }
  });

  it('one-file tree at -l L1 --scan-depth quick: was Certified at exit 0, now Incomplete at exit 1', () => {
    const res = run(['secure', oneFile, '-b', 'oasb-1', '-l', 'L1', '--scan-depth', 'quick', '--no-machine-posture']);
    expect(res.stdout).toContain('Rating: Incomplete\n');
    expect(res.out).not.toMatch(PASSING_WORD);
    expect(res.status).toBe(1);
  });

  it('html and asp carry the same rating as text', () => {
    const html = run(['secure', four, '-b', 'oasb-1', '-l', 'L3', '--no-machine-posture', '--format', 'html']);
    expect(html.stdout).toContain('Incomplete (L3 not assessed)');
    expect(html.status).toBe(1);
    const asp = run(['secure', four, '-b', 'oasb-1', '-l', 'L3', '--no-machine-posture', '--format', 'asp']);
    expect(parseJson(asp.stdout).securityPosture.rating).toBe('Incomplete');
    expect(asp.status).toBe(1);
  });
});
