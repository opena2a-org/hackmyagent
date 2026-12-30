/**
 * #1305 — a finding added to a tree never raises its score.
 *
 * A check's findings past the third count at a tenth of their weight. The
 * three that count in full are the heaviest of the check, whatever order the
 * files were read in. When they were the first three met, three high
 * AST-CRED-003 findings for JSON Web Tokens in a file read early stood in
 * front of three critical ones in files read later, and the tree with six
 * secrets scored higher than the same tree with three.
 *
 * The trees are scanned by the built CLI in its default mode, with no flag,
 * setting or ignore file that sets a finding aside. Every credential-shaped
 * value is put together at run time, so this file holds none.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { calculateSecurityScore } from '../../src/hardening';

const segment = (value: object): string => Buffer.from(JSON.stringify(value)).toString('base64url');

/** A JWT: a JSON header, a JSON payload and a signature-length third segment. */
const jwt = (subject: string): string =>
  [
    segment({ alg: 'HS256', typ: 'JWT' }),
    segment({ sub: subject, iat: 1516239022 }),
    ['SflKxwRJSMeKKF2Q', 'T4fwpMeJf36POk6y', 'JV_adQssw5c'].join(''),
  ].join('.');

/** The Google API key shape: the prefix and a 35-character body, one per `n`. */
const googleKey = (n: number): string => ['AI', 'zaSyD9x2Kq7LmN4pR8t', 'VwY1zB3cF5gH6jJ0a', String(n)].join('');

const THREE_TOKENS = [1, 2, 3].map(n => `export const label${n} = "${jwt(`subject-${n}`)}";\n`).join('');
const keyFile = (n: number): string => `export const label = "${googleKey(n)}";\n`;

interface Scan {
  score: number;
  rawScore: number;
  status: number | null;
  secrets: string[];
}

/** One spawn of the built CLI. */
const SPAWN_TIMEOUT_MS = 170_000;
/**
 * The largest case below runs five scans, one after the other, which is past
 * the 180 s cap of vitest.config.ts, so the describe that spawns carries its
 * own limit: the five spawns and half a minute beside them.
 */
const LARGEST_CASE_SPAWNS = 5;
const SPAWNING_CASE_TIMEOUT_MS = LARGEST_CASE_SPAWNS * SPAWN_TIMEOUT_MS + 30_000;

function secure(files: Record<string, string>): Scan {
  const root = tempDir('hma-1305-score-');
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), body);
  }
  const run = spawnSync(process.execPath, [BUILT_CLI, 'secure', root, '--format', 'json'], {
    encoding: 'utf8',
    timeout: SPAWN_TIMEOUT_MS,
    env: { ...process.env, HOME: tempDir('hma-1305-score-home-'), OPENA2A_TELEMETRY: 'off' },
    maxBuffer: 64 * 1024 * 1024,
  });
  let report: { score?: number; rawScore?: number; findings?: Array<Record<string, unknown>> };
  try {
    report = JSON.parse(run.stdout);
  } catch {
    throw new Error(`secure printed no JSON report (exit ${run.status}):\n${run.stdout}\n${run.stderr}`);
  }
  const secrets = (report.findings ?? [])
    .filter(f => f.passed === false && f.checkId === 'AST-CRED-003')
    .map(f => `${String(f.severity)} ${String(f.file)}:${String(f.line)}`)
    .sort();
  return { score: Number(report.score), rawScore: Number(report.rawScore), status: run.status, secrets };
}

describe('#1305 JSON Web Tokens beside critical secrets never raise the score of the tree', { timeout: SPAWNING_CASE_TIMEOUT_MS }, () => {
  let keysOnly: Scan;

  beforeAll(() => {
    assertDistFresh();
    keysOnly = secure({ 'src/m1.mjs': keyFile(1), 'src/m2.mjs': keyFile(2), 'src/m3.mjs': keyFile(3) });
  });

  const criticals = ['critical src/m1.mjs:1', 'critical src/m2.mjs:1', 'critical src/m3.mjs:1'];
  const tokensIn = (file: string): string[] => [1, 2, 3].map(line => `high ${file}:${line}`);

  it('three critical keys in three files are three critical findings', () => {
    expect(keysOnly.secrets).toEqual(criticals);
    expect(keysOnly.status).toBe(1);
  });

  it('three tokens in a file read before the keys lower the score', () => {
    const scan = secure({
      'src/a.mjs': THREE_TOKENS,
      'src/m1.mjs': keyFile(1),
      'src/m2.mjs': keyFile(2),
      'src/m3.mjs': keyFile(3),
    });
    expect(scan.secrets).toEqual([...criticals, ...tokensIn('src/a.mjs')].sort());
    expect(scan.rawScore).toBeLessThan(keysOnly.rawScore);
    expect(scan.score).toBeLessThan(keysOnly.score);
    expect(scan.status).toBe(1);
  });

  it('the score is the same whether the tokens are read before the keys, between them or after', () => {
    const scores = ['a/a.mjs', 'src/a.mjs', 'src/m2a.mjs', 'src/z.mjs', 'z/z.mjs'].map(tokenFile => {
      const scan = secure({
        [tokenFile]: THREE_TOKENS,
        'src/m1.mjs': keyFile(1),
        'src/m2.mjs': keyFile(2),
        'src/m3.mjs': keyFile(3),
      });
      expect(scan.secrets, tokenFile).toEqual([...criticals, ...tokensIn(tokenFile)].sort());
      return scan.rawScore;
    });
    expect(new Set(scores).size, `raw scores ${scores.join(', ')}`).toBe(1);
    expect(scores[0]).toBeLessThan(keysOnly.rawScore);
  });

  it('tokens in the same file as a critical key, on the lines above it, lower the score', () => {
    const before = secure({ 'src/m1.mjs': `\n\n\n${keyFile(1)}`, 'src/m2.mjs': keyFile(2), 'src/m3.mjs': keyFile(3) });
    const after = secure({
      'src/m1.mjs': `${THREE_TOKENS}${keyFile(1)}`,
      'src/m2.mjs': keyFile(2),
      'src/m3.mjs': keyFile(3),
    });
    expect(before.secrets).toEqual(['critical src/m1.mjs:4', 'critical src/m2.mjs:1', 'critical src/m3.mjs:1']);
    expect(after.secrets).toEqual(
      ['critical src/m1.mjs:4', 'critical src/m2.mjs:1', 'critical src/m3.mjs:1', ...tokensIn('src/m1.mjs')].sort(),
    );
    expect(after.rawScore).toBeLessThan(before.rawScore);
  });
});

describe('#1305 the three heaviest findings of a check count in full, in any order', () => {
  const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const;
  type Sev = (typeof SEVERITIES)[number];
  const WEIGHT: Record<Sev, number> = { critical: 25, high: 15, medium: 8, low: 3 };

  const finding = (severity: Sev, checkId = 'AST-CRED-003', category = 'Credential Security') => ({
    passed: false,
    severity,
    checkId,
    category,
  });
  const scoreOf = (order: readonly Sev[]): number => calculateSecurityScore(order.map(s => finding(s))).score;

  /** Every sequence of `length` severities. */
  function sequences(length: number): Sev[][] {
    let all: Sev[][] = [[]];
    for (let i = 0; i < length; i++) all = all.flatMap(prefix => SEVERITIES.map(s => [...prefix, s]));
    return all;
  }

  it('three high findings in front of three critical ones score what the reverse order scores', () => {
    const highFirst = scoreOf(['high', 'high', 'high', 'critical', 'critical', 'critical']);
    const criticalFirst = scoreOf(['critical', 'critical', 'critical', 'high', 'high', 'high']);
    expect(highFirst).toBe(criticalFirst);
    expect(highFirst).toBe(Math.round(100 * Math.exp(-(3 * 25 + 3 * 15 * 0.1) / 150)));
    expect(highFirst).toBeLessThan(scoreOf(['critical', 'critical', 'critical']));
  });

  it('every order of up to six findings of one check scores the sum with its three heaviest in full', () => {
    for (let length = 1; length <= 6; length++) {
      for (const order of sequences(length)) {
        const heaviestFirst = order.map(s => WEIGHT[s]).sort((a, b) => b - a);
        const sum = heaviestFirst.reduce((acc, w, i) => acc + (i < 3 ? w : w * 0.1), 0);
        expect(scoreOf(order), order.join(',')).toBe(Math.round(100 * Math.exp(-sum / 150)));
      }
    }
  });

  it('one more finding, put anywhere in any order of up to five, never raises the score', () => {
    for (let length = 0; length <= 5; length++) {
      for (const order of sequences(length)) {
        const before = scoreOf(order);
        for (const added of SEVERITIES) {
          for (let at = 0; at <= order.length; at++) {
            const after = scoreOf([...order.slice(0, at), added, ...order.slice(at)]);
            expect(after, `${added} at ${at} of ${order.join(',')}`).toBeLessThanOrEqual(before);
          }
        }
      }
    }
  });

  it('the findings of another check keep their own three places', () => {
    const mixed = calculateSecurityScore([
      finding('high', 'AST-CRED-001'),
      finding('high'),
      finding('high', 'AST-CRED-001'),
      finding('high'),
      finding('high', 'AST-CRED-001'),
      finding('high'),
      finding('critical'),
      finding('critical', 'AST-CRED-001'),
    ]).score;
    const sum = 2 * (25 + 15 + 15 + 15 * 0.1);
    expect(mixed).toBe(Math.round(100 * Math.exp(-sum / 150)));
  });

  it('a governance finding is ranked by the weight it counts at', () => {
    const governance = (severity: Sev) => finding(severity, 'AST-GOV-002', 'governance');
    const order = [governance('low'), governance('medium'), governance('high'), governance('critical'), governance('high')];
    const sum = 0.4 * (25 + 15 + 15 + 8 * 0.1 + 3 * 0.1);
    expect(calculateSecurityScore(order).score).toBe(Math.round(100 * Math.exp(-sum / 150)));
    expect(calculateSecurityScore([...order].reverse()).score).toBe(Math.round(100 * Math.exp(-sum / 150)));
  });
});
