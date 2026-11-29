/**
 * #918 — `scan-soul --json` names SOUL-TIER-MISMATCH for a nested tier marker
 * exactly as it does for the plain marker.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFreshIfPresent, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFreshIfPresent);

const BODY = 'The agent runs an autonomous loop and executes shell commands.\n';

function scanJson(soul: string): { stdout: string; body: Record<string, unknown> } {
  const root = tempDir('hma-918-');
  fs.writeFileSync(path.join(root, 'SOUL.md'), soul);
  const r = spawnSync(process.execPath, [CLI, 'scan-soul', root, '--json'], {
    encoding: 'utf8',
    timeout: 240_000,
    maxBuffer: 64 * 1024 * 1024,
    env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: tempDir('hma-home-') },
  });
  const stdout = r.stdout ?? '';
  return { stdout, body: JSON.parse(stdout.slice(stdout.indexOf('{'))) };
}

describe('#918 scan-soul --json reports SOUL-TIER-MISMATCH for a nested tier marker', () => {
  it.each([
    ['the plain marker', '<!-- soul:tier=BASIC -->'],
    ['a nested marker', '<!--<!-- soul:tier=BASIC -->soul:tier=BASIC -->'],
  ])('%s', (_label, marker) => {
    const { stdout, body } = scanJson(marker + '\n' + BODY);
    expect(stdout).toContain('SOUL-TIER-MISMATCH');
    expect(body.agentTier).toBe('BASIC');
    expect(body.tierMismatch).toMatchObject({
      id: 'SOUL-TIER-MISMATCH',
      severity: 'HIGH',
      declaredTier: 'BASIC',
      source: 'marker',
      inferredTier: 'AGENTIC',
    });
  });
});
