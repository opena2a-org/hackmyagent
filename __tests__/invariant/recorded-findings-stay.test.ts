/**
 * Every recorded finding is still on every output of `secure`.
 *
 * Each host of `invariant-hosts.ts` is scanned once for each output: `--json`,
 * the default report, `--verbose`, SARIF and HTML. What
 * `__tests__/fixtures/invariant/recorded/<host>.json` holds must still be
 * there, as severe and as visible. A finding beyond the recorded rows is
 * ignored, so a change that adds one changes no recorded file; when the added
 * finding pushes a recorded one out of its place in the report, this is where
 * it shows.
 *
 * `HMA_INVARIANT_RECORD=1 npx vitest run __tests__/invariant/recorded-findings-stay.test.ts`
 * writes the recorded files. Without the variable no test writes one.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs';
import { assertDistFresh } from '../helpers/dist-freshness';
import { HOSTS, hostById } from '../helpers/invariant-hosts';
import {
  RECORDED_DIR, holds, losses, observe, readRecorded, recordedPath, serialize,
  type LossKind, type ObservedHost, type RecordedHost,
} from '../helpers/invariant-surfaces';

const RECORD = process.env.HMA_INVARIANT_RECORD === '1';

describe('every recorded finding stays on every output of secure', { timeout: 900_000 }, () => {
  const observed = new Map<string, ObservedHost>();
  const recorded = new Map<string, RecordedHost>();

  beforeAll(async () => {
    assertDistFresh();
    for (const host of HOSTS) observed.set(host.id, await observe(host));
    if (RECORD) {
      fs.mkdirSync(RECORDED_DIR, { recursive: true });
      for (const { id } of HOSTS) fs.writeFileSync(recordedPath(id), serialize(observed.get(id)!));
    }
    for (const { id } of HOSTS) recorded.set(id, readRecorded(id));
  }, 900_000);

  /** Every loss of the given kinds, over all hosts. */
  const lost = (...kinds: LossKind[]): string[] =>
    HOSTS.flatMap(({ id }) => losses(recorded.get(id)!, observed.get(id)!)
      .filter(({ kind }) => kinds.includes(kind))
      .map(({ kind, what }) => `${id}: ${kind}: ${what}`));

  it('each host has one recorded file, with rows in it', () => {
    expect(fs.readdirSync(RECORDED_DIR).sort()).toEqual(HOSTS.map(({ id }) => `${id}.json`).sort());
    for (const { id } of HOSTS) expect(recorded.get(id)!.rows.length, id).toBeGreaterThan(0);
  });

  // Red when `isReportableFinding` (src/hardening/scanner.ts) returns false
  // for one recorded check id.
  it('--json lists each recorded finding, in its file and on its line', () => {
    expect(lost('rows')).toEqual([]);
  });

  // Red when the `severity: 'high'` a recorded check is pushed with
  // (src/hardening/scanner.ts, src/semantic/, src/nanomind-core/analyzers/)
  // becomes 'medium'.
  it('--json gives each no lower severity, with its guidance and its fix', () => {
    expect(lost('severity', 'help')).toEqual([]);
  });

  // Red when, in `displayUnifiedCheck` (src/cli.ts):
  //   `const limit = verbose ? failed.length : 10` says 9 (text-ten);
  //   `if (totalFindings > 20 && !verbose)` says 19 (text-twenty);
  //   `if (other.name === f.name)` is `if (true)` (text-ten).
  it('the default report shows each as visibly as recorded', () => {
    expect(lost('text')).toEqual([]);
  });

  // Red when `const limit = verbose ? failed.length : 10` (src/cli.ts) is 10
  // for both.
  it('--verbose gives each a block', () => {
    expect(lost('verbose')).toEqual([]);
  });

  // Red when `failed.sort(compareFindingsByTier)` (src/cli.ts) is
  // turned round: the high finding is printed and folds the critical one.
  it('text-fold: the critical finding has its own block, or a fold line that says critical', () => {
    const critical = recorded.get('text-fold')!.rows.filter((r) => r.severity === 'critical');
    expect(critical).toHaveLength(1);
    const { blocks } = observed.get('text-fold')!.shown.text;
    const own = blocks.some((b) => b.checkId === critical[0].checkId && b.severity === 'critical'
      && b.at === `${critical[0].file}:${critical[0].line}`);
    const folded = blocks.some((b) => b.checkId === critical[0].checkId && b.fold?.severity === 'critical');
    expect(own || folded).toBe(true);
  });

  // Red when `MAX_FINDINGS_PER_CHECK = 3` in `calculateSecurityScore`
  // (src/hardening/scanner.ts) is 2 (score-slots).
  it('no score is above the recorded one', () => {
    expect(lost('score')).toEqual([]);
  });

  // Red when `|| f.severity === 'high'` is dropped from `settleSecureExit`
  // (src/hardening/settled-outcome.ts), which gives the `exitCode` of the
  // `--json` document, or from the `const critHigh` line of one output
  // (src/cli.ts), which ends the process: the worst finding of text-ten is
  // high.
  it('a recorded exit of 1 or 2 stays what it is, on every output', () => {
    const worst = recorded.get('text-ten')!.rows.map((r) => r.severity);
    expect(worst).toContain('high');
    expect(worst).not.toContain('critical');
    expect(lost('exit')).toEqual([]);
  });

  // Red when `const issues = findings.filter(...)` in `generateScanSarif`
  // (src/cli.ts) ends in `.slice(0, 5)`.
  it('SARIF has a result for each, at no lower level', () => {
    expect(lost('sarif')).toEqual([]);
  });

  // Red when `const issues = scanResult.findings...` in
  // `generateScanHtmlReport` (src/cli.ts) ends in `.slice(0, 5)`.
  it('HTML has a row for each in the issues table', () => {
    expect(lost('html')).toEqual([]);
  });

  // Red when `findingMatchKey` (src/nanomind-core/scanner-bridge.ts) returns
  // the file alone: the static finding takes the semantic one in.
  it('merge-rows: the static and the semantic finding of one file are two rows', () => {
    const onOutputs = recorded.get('merge-rows')!.rows.filter((r) => r.text !== 'unlisted');
    expect(onOutputs.map((r) => [r.checkId, r.file])).toEqual([['AST-PROMPT-003', 'SKILL.md'], ['SKILL-001', 'SKILL.md']]);
    expect(holds(recorded.get('merge-rows')!, observed.get(hostById('merge-rows').id)!)).toBe(true);
  });
});
