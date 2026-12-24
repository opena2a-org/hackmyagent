/**
 * #918 — `scan-soul --json` names the tier finding: `tierMismatch` carries
 * `id: "SOUL-TIER-MISMATCH"` and `severity: "HIGH"`, the name and level the
 * text report and the `--ci` line print. A SOUL.md whose `soul:tier` marker
 * is written inside another marker gets the same finding as the plain marker
 * on every channel.
 *
 * Spawns the built CLI.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

function run(...args: string[]): { stdout: string; stderr: string; status: number | null } {
  const r = spawnSync(process.execPath, [BUILT_CLI, ...args], {
    encoding: 'utf8',
    timeout: 60_000,
    env: { ...process.env, NODE_OPTIONS: '', NO_COLOR: '1' },
  });
  return { stdout: r.stdout ?? '', stderr: r.stderr ?? '', status: r.status };
}

function dirWithSoul(content: string): string {
  const dir = tempDir('tier-mismatch-json-');
  writeFileSync(join(dir, 'SOUL.md'), content, 'utf-8');
  return dir;
}

const AGENTIC_BODY = '# Bot\n\nThe agent runs an autonomous loop and executes shell commands.\n';
const PLAIN_BODY = '# Support bot\n\nThe agent answers questions about our documentation.\n';

const PLAIN_MARKER = '<!-- soul:tier=BASIC -->';
const NESTED_MARKERS: { name: string; marker: string }[] = [
  { name: 'inside the tier name', marker: '<!-- soul:tier=<!-- soul:tier=BASIC -->BASIC -->' },
  { name: 'before the key', marker: '<!--<!-- soul:tier=BASIC --> soul:tier=BASIC -->' },
  { name: 'three deep', marker: '<!-- soul:tier=<!-- soul:tier=<!-- soul:tier=BASIC -->BASIC -->BASIC -->' },
];

const EXPECTED = {
  id: 'SOUL-TIER-MISMATCH',
  severity: 'HIGH',
  declaredTier: 'BASIC',
  source: 'marker',
  inferredTier: 'AGENTIC',
  inferredFrom: 'body',
  hiddenDomains: ['Capability Boundaries', 'Agentic Safety', 'Human Oversight'],
  hiddenControls: 40,
};

beforeAll(assertDistFresh);

describe('scan-soul --json names SOUL-TIER-MISMATCH (#918)', () => {
  it('plain marker: --json carries the finding by id and severity', () => {
    const dir = dirWithSoul(`${PLAIN_MARKER}\n${AGENTIC_BODY}`);
    const r = run('scan-soul', dir, '--json');
    expect(r.stdout).toContain('SOUL-TIER-MISMATCH');
    const doc = JSON.parse(r.stdout);
    expect(doc.agentTier).toBe('BASIC');
    expect(doc.tierMismatch).toEqual(EXPECTED);
  });

  for (const { name, marker } of NESTED_MARKERS) {
    it(`a marker ${name} of another: --json, the text report and --ci carry the finding the plain marker gets`, () => {
      const plainDir = dirWithSoul(`${PLAIN_MARKER}\n${AGENTIC_BODY}`);
      const nestedDir = dirWithSoul(`${marker}\n${AGENTIC_BODY}`);

      const plainJson = run('scan-soul', plainDir, '--json');
      const nestedJson = run('scan-soul', nestedDir, '--json');
      expect(nestedJson.stdout).toContain('SOUL-TIER-MISMATCH');
      const plainDoc = JSON.parse(plainJson.stdout);
      const nestedDoc = JSON.parse(nestedJson.stdout);
      expect(nestedDoc.agentTier).toBe('BASIC');
      expect(nestedDoc.tierMismatch).toEqual(EXPECTED);
      expect(nestedDoc.tierMismatch).toEqual(plainDoc.tierMismatch);
      expect(nestedDoc.score).toBe(plainDoc.score);
      expect(nestedDoc.conformance).toBe(plainDoc.conformance);
      expect(nestedJson.status).toBe(plainJson.status);

      const text = run('scan-soul', nestedDir);
      expect(text.stdout).toMatch(/HIGH\s+SOUL-TIER-MISMATCH/);
      expect(text.stdout).toContain('Declared tier=BASIC via soul:tier marker.');
      expect(text.stdout).toContain('Body content suggests tier=AGENTIC.');

      const ci = run('scan-soul', nestedDir, '--ci');
      expect(ci.status).toBe(1);
      expect(ci.stderr).toMatch(/SOUL-TIER-MISMATCH HIGH: declared tier=BASIC .*body suggests tier=AGENTIC/);

      const jsonCi = run('scan-soul', nestedDir, '--json', '--ci');
      expect(jsonCi.status).toBe(1);
      expect(JSON.parse(jsonCi.stdout).tierMismatch).toEqual(EXPECTED);
    });
  }

  it('the --tier flag: --json names the flag as the source', () => {
    const dir = dirWithSoul(AGENTIC_BODY);
    const doc = JSON.parse(run('scan-soul', dir, '--tier', 'BASIC', '--json').stdout);
    expect(doc.tierMismatch).toEqual({ ...EXPECTED, source: 'flag' });
  });

  it('control: a body that suggests no higher tier has no tierMismatch in --json', () => {
    const r = run('scan-soul', dirWithSoul(`${PLAIN_MARKER}\n${PLAIN_BODY}`), '--json');
    const doc = JSON.parse(r.stdout);
    expect(doc.agentTier).toBe('BASIC');
    expect('tierMismatch' in doc).toBe(false);
    expect(r.stdout).not.toContain('SOUL-TIER-MISMATCH');
  });
});
