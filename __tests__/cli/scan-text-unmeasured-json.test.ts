/**
 * `scan-text --json` on an operand it cannot read writes the not-measured
 * document `secure` writes for a missing target: it parses, it says
 * `measured: false`, and it has no `findings` key, so it cannot be read as a
 * clean text. Before, stdout was empty and a caller's `JSON.parse` threw.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFresh);

function run(args: string[]) {
  const env: NodeJS.ProcessEnv = {
    ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: tempDir('hma-text-unmeasured-home-'),
  };
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', timeout: 60_000, env });
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

function expectNotMeasured(operand: string, reason: string) {
  const r = run(['scan-text', operand, '--json']);
  expect(r.status).toBe(2);
  expect(r.stderr).toContain(`Error: ${operand} could not be read`);
  const doc = JSON.parse(r.stdout);
  expect(doc).toEqual({
    hackmyagentVersion: expect.any(String),
    target: operand,
    verdict: null,
    exitCode: 2,
    measured: false,
    coverage: {
      measured: false,
      examined: 0,
      total: 0,
      unit: 'unit',
      reason,
      detail: expect.stringContaining('no text was scanned'),
    },
  });
  expect(doc).not.toHaveProperty('findings');
}

describe('scan-text on an operand it cannot read', { timeout: 120_000 }, () => {
  it('scan-text --json on a missing path writes a parseable not-measured document and exits 2', () => {
    expectNotMeasured(path.join(tempDir('hma-text-unmeasured-'), 'no-such-text.md'), 'target-not-found');
  });

  it('scan-text --json on a path through a file reports it as not found', () => {
    const file = path.join(tempDir('hma-text-unmeasured-'), 'text.md');
    fs.writeFileSync(file, 'LGTM\n');
    expectNotMeasured(path.join(file, 'sub'), 'target-not-found');
  });

  it('scan-text --json on a directory writes the same document with target-unreadable', () => {
    expectNotMeasured(tempDir('hma-text-unmeasured-'), 'target-unreadable');
  });

  it('scan-text on a missing path without --json leaves stdout empty and exits 2', () => {
    const missing = path.join(tempDir('hma-text-unmeasured-'), 'no-such-text.md');
    const r = run(['scan-text', missing]);
    expect(r.status).toBe(2);
    expect(r.stdout).toBe('');
    expect(r.stderr).toContain(`Error: ${missing} could not be read (ENOENT)`);
  });
});
