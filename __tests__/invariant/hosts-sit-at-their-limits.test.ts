/**
 * Each built host sits AT its limit, shown by what one finding more does.
 *
 * A host that has drifted below its limit would let a change add a finding
 * without moving a recorded one, and hold nothing. So each is scanned beside
 * the same tree with one plain finding more (`withOneMore`), and the report,
 * the score or the merge must answer the added finding the way it does past
 * the limit. No limit is written here: the reports say where it is.
 *
 * `text-ten` and `text-twenty` sit at a count, past which the report cuts the
 * list or leaves it. The other three sit at a rule that never does either, so
 * each states its own.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { assertDistFresh } from '../helpers/dist-freshness';
import { BUILT_HOST_IDS, hostById, plant, withOneMore } from '../helpers/invariant-hosts';
import {
  SURFACES, readRecorded, readTextReport, secure, type JsonReport, type TextReport,
} from '../helpers/invariant-surfaces';

const text = async (tree: string): Promise<TextReport> => readTextReport((await secure(tree, SURFACES.text)).stdout);
const json = async (tree: string): Promise<JsonReport> => JSON.parse((await secure(tree, SURFACES.json)).stdout) as JsonReport;

/** The host's default report, and that of the same host with one finding more. */
const both = (id: string): Promise<[TextReport, TextReport]> => {
  const host = hostById(id);
  return Promise.all([text(plant(host)), text(plant(withOneMore(host)))]);
};

const folded = (report: TextReport): number => report.blocks.reduce((n, b) => n + (b.fold?.count ?? 0), 0);

/** Every finding is printed or counted by a fold line. */
const showsEach = (report: TextReport): boolean => report.mode === 'list' && report.tail === 0;

describe('each built host sits at its limit', { timeout: 900_000 }, () => {
  beforeAll(assertDistFresh);

  it('every built host is held below', () => {
    expect([...BUILT_HOST_IDS].sort()).toEqual(['merge-rows', 'score-slots', 'text-fold', 'text-ten', 'text-twenty']);
  });

  // Red when `const limit = verbose ? failed.length : 10` (src/cli.ts) says 9
  // or 11.
  it('text-ten: each finding has its own block, and one more does not fit', async () => {
    const [host, more] = await both('text-ten');
    expect(showsEach(host)).toBe(true);
    expect(folded(host)).toBe(0);
    expect(more.mode).toBe('list');
    expect(more.blocks).toHaveLength(host.blocks.length);
    expect(more.tail).toBe(1);
  });

  // Red when `if (totalFindings > 20 && !verbose)` (src/cli.ts) says 19 or 21.
  it('text-twenty: each finding is printed or folded, and one more turns the list into a table', async () => {
    const [host, more] = await both('text-twenty');
    expect(showsEach(host)).toBe(true);
    expect(folded(host)).toBe(host.blocks.length);
    expect(more.mode).toBe('grouped');
  });

  // Red when `if (otherDir === dir)` (src/cli.ts) is `if (false)`: nothing
  // folds.
  it('text-fold: one block with one finding folded, and one more goes under the same fold', async () => {
    const [host, more] = await both('text-fold');
    for (const report of [host, more]) {
      expect(showsEach(report)).toBe(true);
      expect(report.blocks).toHaveLength(1);
    }
    expect(folded(host)).toBe(1);
    expect(folded(more)).toBe(2);
  });

  // Red when `MAX_FINDINGS_PER_CHECK = 3` (src/hardening/scanner.ts) says 4:
  // the added finding costs as much as each before it.
  it('score-slots: each finding costs the full weight, and one more costs less', async () => {
    const host = readRecorded('score-slots');
    const findings = host.rows.filter((r) => r.text !== 'unlisted');
    expect(new Set(findings.map((r) => `${r.checkId} ${r.file} ${r.severity}`)).size).toBe(1);
    expect(findings[0].severity).toBe('critical');

    const more = await json(plant(withOneMore(hostById('score-slots'))));
    expect(more.findings.filter((f) => f.passed === false)).toHaveLength(findings.length + 1);
    // The score decays by one factor for each finding at full weight.
    const factor = (host.score / 100) ** (1 / findings.length);
    const atFullWeight = Math.round(host.score * factor);
    expect(more.score).toBeLessThanOrEqual(host.score);
    expect(more.score).toBeGreaterThan(atFullWeight + 1);
  });

  // Red when `findingMatchKey` (src/nanomind-core/scanner-bridge.ts) returns
  // the file alone: the semantic finding is taken in.
  it('merge-rows: one row for each attack class on the file, and one more class is one more row', async () => {
    const host = readRecorded('merge-rows').rows.filter((r) => r.text !== 'unlisted');
    expect(new Set(host.map((r) => r.file)).size).toBe(1);

    const more = await json(plant(withOneMore(hostById('merge-rows'))));
    const rows = more.findings.filter((f) => f.passed === false);
    expect(rows).toHaveLength(host.length + 1);
    expect(rows.map((f) => f.checkId)).toEqual(expect.arrayContaining(host.map((r) => r.checkId)));
    expect(new Set(rows.map((f) => f.file)).size).toBe(1);
  });
});
