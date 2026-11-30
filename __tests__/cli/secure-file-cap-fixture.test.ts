/**
 * #546 — the fixture for the NEMO per-extension file cap is not vacuous.
 *
 * A regression test for the cap needs a tree that `secure` reads with the cap
 * in force and whose hazard lies past it. Without one, a test that asserts
 * the hazard is reported passes whether or not the cap still drops it.
 *
 * The tree comes from `writeFileCapFixture` (__tests__/helpers/file-cap-fixture.ts):
 * padding `.js` files plus one hazardous `.js` file that is last in the walk.
 * The two cases below differ only in one padding file.
 *
 *   - 199 padding files: 200 `.js` files, all inside the cap. `secure`
 *     reports the hazard as NEMO-005 at critical and exits non-zero. This is
 *     the control: the hazard is one the scan reports when it reads the file.
 *   - 200 padding files: 201 `.js` files. On the default branch today the
 *     cap reads the first 200, the coverage record names the `nemo-source`
 *     cap with one file not read, the report holds no NEMO-005 failure, no
 *     critical or high finding, and `secure` exits 0.
 *
 * The second case is what the fixture is for: it shows the cap, and only the
 * cap, decides the outcome. The change that makes the scan read past the cap
 * makes its expectation untrue, and changes it.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { assertDistFreshIfPresent, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import {
  HAZARD_CHECK_ID,
  HAZARD_LINE,
  HAZARD_SEVERITY,
  NEMO_FILE_CAP,
  writeFileCapFixture,
} from '../helpers/file-cap-fixture';

beforeAll(assertDistFreshIfPresent);

interface Finding {
  checkId: string;
  severity: string;
  passed: boolean;
  file?: string;
  line?: number;
}

interface Report {
  findings: Finding[];
  allFindings?: Finding[];
  exitCode: number;
  counts: Record<string, number>;
  coverage: {
    truncations?: { layer: string; cap: number; prefixes: string[]; reason: string }[];
    executions: { method: string; filesRead: number }[];
  };
}

function secureJson(root: string): { status: number | null; report: Report } {
  const r = spawnSync(process.execPath, [CLI, 'secure', '.', '--json'], {
    cwd: root,
    encoding: 'utf8',
    timeout: 150_000,
    maxBuffer: 64 * 1024 * 1024,
    env: {
      ...process.env,
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      HOME: tempDir('hma-546-home-'),
    },
  });
  if (r.error) throw r.error;
  let report: Report;
  try {
    report = JSON.parse(r.stdout) as Report;
  } catch {
    throw new Error(`secure --json printed no JSON (status ${r.status}):\n${r.stdout}\n${r.stderr}`);
  }
  return { status: r.status, report };
}

function hazardFailures(report: Report, hazard: string): Finding[] {
  return [...report.findings, ...(report.allFindings ?? [])].filter(
    (f) => f.checkId === HAZARD_CHECK_ID && !f.passed && f.file === hazard,
  );
}

function nemoExecution(report: Report) {
  return report.coverage.executions.find((e) => e.method === 'checkNemoClawPatterns');
}

describe('#546 the NEMO file-cap fixture', () => {
  it('inside the cap, secure reports the hazard at critical and exits non-zero', () => {
    const root = tempDir('hma-546-inside-');
    const { hazard, listing } = writeFileCapFixture(root, NEMO_FILE_CAP - 1);
    expect(listing).toHaveLength(NEMO_FILE_CAP);
    expect(listing[listing.length - 1]).toBe(hazard);

    const { status, report } = secureJson(root);

    const hits = hazardFailures(report, hazard);
    expect(hits.length).toBeGreaterThan(0);
    for (const f of hits) {
      expect(f.severity).toBe(HAZARD_SEVERITY);
      expect(f.line).toBe(HAZARD_LINE);
    }
    expect(nemoExecution(report)?.filesRead).toBe(NEMO_FILE_CAP);
    expect((report.coverage.truncations ?? []).filter((t) => t.layer === 'nemo-source')).toEqual([]);
    expect(report.exitCode).not.toBe(0);
    expect(status).toBe(report.exitCode);
  });

  it('one file past the cap, the hazard is the file the cap leaves out and secure exits 0', () => {
    const root = tempDir('hma-546-past-');
    const { hazard, listing } = writeFileCapFixture(root, NEMO_FILE_CAP);
    expect(listing).toHaveLength(NEMO_FILE_CAP + 1);
    expect(listing[listing.length - 1]).toBe(hazard);

    const { status, report } = secureJson(root);

    expect(nemoExecution(report)?.filesRead).toBe(NEMO_FILE_CAP);
    expect((report.coverage.truncations ?? []).filter((t) => t.layer === 'nemo-source')).toEqual([
      {
        layer: 'nemo-source',
        cap: NEMO_FILE_CAP,
        prefixes: ['NEMO'],
        reason: `capped at ${NEMO_FILE_CAP} files per extension — 1 source file not read`,
      },
    ]);
    expect(hazardFailures(report, hazard)).toEqual([]);
    expect(report.counts.critical ?? 0).toBe(0);
    expect(report.counts.high ?? 0).toBe(0);
    expect(report.exitCode).toBe(0);
    expect(status).toBe(0);
  });
});
