/**
 * A finding that took in another check's finding of the same issue says so
 * wherever its check id is shown: on its `Check:` line in the text report,
 * as `alsoReportedBy` in `--json`, in the result's `properties` in SARIF,
 * beside the check id in the HTML report and in `ProductFields` in ASFF.
 *
 * Run on the build, in a copy of test-fixtures/insecure-openclaw, where the
 * static check SKILL-006 and the semantic check AST-EXFIL-001 report the same
 * issue in skills/malicious-skill/SKILL.md.
 *
 * This suite holds, for each format:
 *
 *  - the finding that took one in names the semantic check, with the count 1;
 *  - a finding that took nothing in is written as it was: the bare
 *    `Check: <id>` line, no `alsoReportedBy` key, no added property.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { cpSync } from 'node:fs';
import path from 'node:path';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const ROOT = path.resolve(__dirname, '../..');
const TAKER = 'SKILL-006';
const TAKER_FILE = 'skills/malicious-skill/SKILL.md';
const TAKEN = 'AST-EXFIL-001';
const RECORD = [{ checkId: TAKEN, count: 1 }];

interface JsonFinding {
  checkId: string;
  file?: string;
  passed?: boolean;
  alsoReportedBy?: Array<{ checkId: string; count: number }>;
}

let tree: string;
let home: string;

/** One run of `secure` on the copy; one HOME for every run. Returns stdout. */
function secure(...args: string[]): string {
  const run = spawnSync(process.execPath, [CLI, 'secure', tree, '--no-machine-posture', ...args], {
    encoding: 'utf8',
    timeout: 240_000,
    maxBuffer: 64 * 1024 * 1024,
    env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: home },
  });
  // The fixture is insecure on purpose: the scan ends with exit code 1.
  expect(run.status, run.stderr).toBe(1);
  return run.stdout ?? '';
}

describe('a finding that took in another check\'s finding says so in every format', { timeout: 600_000 }, () => {
  let findings: JsonFinding[];
  /** Check ids of the findings that took one in, and of those with no such finding at all. */
  let takers: Set<string>;
  let neverTakers: string[];

  beforeAll(() => {
    assertDistFresh();
    tree = tempDir('hma-also-reported-');
    home = tempDir('hma-also-reported-home-');
    cpSync(path.join(ROOT, 'test-fixtures', 'insecure-openclaw'), tree, { recursive: true });

    findings = (JSON.parse(secure('--json')) as { findings: JsonFinding[] }).findings;
    takers = new Set(findings.filter((f) => f.alsoReportedBy).map((f) => f.checkId));
    neverTakers = [...new Set(findings.filter((f) => !takers.has(f.checkId)).map((f) => f.checkId))];
  });

  it('--json: one finding for the issue, which names the semantic check with the count 1; the others carry no such key', () => {
    const atFile = findings.filter((f) => f.file === TAKER_FILE);
    const taker = atFile.filter((f) => f.checkId === TAKER);

    expect(taker).toHaveLength(1);
    expect(taker[0].alsoReportedBy).toEqual(RECORD);
    // The semantic finding is not listed beside it.
    expect(atFile.filter((f) => f.checkId === TAKEN)).toEqual([]);

    expect(neverTakers.length).toBeGreaterThan(0);
    for (const f of findings) {
      if (f.alsoReportedBy === undefined) {
        expect(Object.hasOwn(f, 'alsoReportedBy'), f.checkId).toBe(false);
        continue;
      }
      // Check ids and counts, and nothing else.
      expect(f.alsoReportedBy.length, f.checkId).toBeGreaterThan(0);
      for (const entry of f.alsoReportedBy) {
        expect(Object.keys(entry).sort()).toEqual(['checkId', 'count']);
        expect(entry.checkId).toMatch(/^[A-Z][A-Z0-9-]*$/);
        expect(Number.isInteger(entry.count) && entry.count >= 1).toBe(true);
      }
    }
  });

  it('text: the addition is on the finding\'s Check: line; every other Check: line is the bare line', () => {
    const lines = secure('--verbose').split('\n').filter((l) => l.includes('Check: '));
    const added = lines.filter((l) => l.includes('also reported by'));
    const bare = lines.filter((l) => !l.includes('also reported by'));

    expect(lines).toContain(`  │ Check: ${TAKER} · also reported by ${TAKEN} (1 finding)`);
    expect(new Set(added.map((l) => /Check: (\S+) · also reported by /.exec(l)?.[1]))).toEqual(takers);

    expect(bare.length).toBeGreaterThan(0);
    for (const line of bare) expect(line).toMatch(/^ {2}│ Check: [A-Z][A-Z0-9-]*$/);
    // A check none of whose findings took one in prints only the bare line.
    const shown = neverTakers.filter((id) => lines.some((l) => l.endsWith(`Check: ${id}`)));
    expect(shown.length).toBeGreaterThan(0);
    for (const id of neverTakers) expect(added.some((l) => l.includes(`Check: ${id} `)), id).toBe(false);
  });

  it('--format sarif: the result carries the record in its properties; a result that took nothing in has no properties', () => {
    const results = (JSON.parse(secure('--format', 'sarif')) as {
      runs: Array<{ results: Array<{ ruleId: string; properties?: { alsoReportedBy?: unknown } }> }>;
    }).runs[0].results;

    const taker = results.filter((r) => r.ruleId === TAKER && r.properties?.alsoReportedBy);
    expect(taker).toHaveLength(1);
    expect(taker[0].properties).toEqual({ alsoReportedBy: RECORD });
    expect(new Set(results.filter((r) => r.properties?.alsoReportedBy).map((r) => r.ruleId))).toEqual(takers);

    const others = results.filter((r) => neverTakers.includes(r.ruleId));
    expect(others.length).toBeGreaterThan(0);
    for (const r of others) expect(Object.hasOwn(r, 'properties'), r.ruleId).toBe(false);
  });

  it('--format html: the words follow the check id in its cell; a finding that took nothing in has the bare cell', () => {
    const html = secure('--format', 'html');

    expect(html).toContain(`<td><code>${TAKER}</code> also reported by ${TAKEN} (1 finding)</td>`);
    const cells = html.split('\n').filter((l) => /^\s*<td><code>[A-Z][A-Z0-9-]*<\/code>/.test(l));
    const others = cells.filter((l) => neverTakers.some((id) => l.includes(`<code>${id}</code>`)));
    expect(others.length).toBeGreaterThan(0);
    for (const cell of others) expect(cell).toMatch(/^ {8}<td><code>[A-Z][A-Z0-9-]*<\/code><\/td>$/);
  });

  it('--format asff: ProductFields carries the record as ID:count; a finding that took nothing in has the keys it had', () => {
    const out = secure('--format', 'asff');
    const asff = JSON.parse(out.slice(out.indexOf('['), out.lastIndexOf(']') + 1)) as Array<{
      ProductFields: Record<string, string>;
    }>;
    const idOf = (f: { ProductFields: Record<string, string> }) => f.ProductFields['opena2a/checkId'];

    const taker = asff.filter((f) => idOf(f) === TAKER && f.ProductFields['opena2a/alsoReportedBy']);
    expect(taker).toHaveLength(1);
    expect(taker[0].ProductFields['opena2a/alsoReportedBy']).toBe(`${TAKEN}:1`);

    const others = asff.filter((f) => neverTakers.includes(idOf(f)));
    expect(others.length).toBeGreaterThan(0);
    for (const f of others) {
      const extra = Object.keys(f.ProductFields).filter(
        (k) => !['opena2a/checkId', 'opena2a/scanner', 'opena2a/scannerVersion', 'opena2a/techniqueIds'].includes(k),
      );
      expect(extra, idOf(f)).toEqual([]);
    }
  });
});
