/**
 * `scan-soul` and `red-team` on a target that does not exist end the way
 * `secure`, `check`, `detect` and `scan-text` do: NOT MEASURED, exit 2 (#1111).
 *
 * RED-ON-BASE: on a4591973 both exited 1, the code `scan-soul` gives a
 * governance file missing a critical control, so a missing directory read as
 * a failing grade.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as path from 'node:path';
import { assertDistFreshIfPresent, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir as tmp } from '../helpers/temp-dir';

beforeAll(assertDistFreshIfPresent);

function run(args: string[]) {
  const env: NodeJS.ProcessEnv = { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: tmp('hma-missing-exit-home-') };
  delete env.ANTHROPIC_API_KEY;
  delete env.OPENAI_API_KEY;
  delete env.CI;
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', timeout: 120_000, env });
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

describe('a missing target is not measured, exit 2', { timeout: 300_000 }, () => {
  it('RED-ON-BASE: scan-soul on a directory that does not exist', () => {
    const missing = path.join(tmp('hma-soul-missing-'), 'does-not-exist');
    const r = run(['scan-soul', missing]);
    expect(r.status, r.stdout + r.stderr).toBe(2);
    expect(r.stderr).toContain('NOT MEASURED');
    expect(r.stderr).toContain('does not exist, so nothing was scanned.');
    expect(r.stdout + r.stderr).not.toMatch(/Conformance:/);
  });

  it('RED-ON-BASE: red-team on a file that does not exist', () => {
    const missing = path.join(tmp('hma-redteam-missing-'), 'SKILL.md');
    const r = run(['red-team', missing]);
    expect(r.status, r.stdout + r.stderr).toBe(2);
    expect(r.stderr).toContain('No such file or directory');
    expect(r.stderr).toContain('NOT MEASURED');
    expect(r.stderr).toContain('does not exist, so nothing was scanned.');
  });
});
