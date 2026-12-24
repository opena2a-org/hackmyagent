/**
 * #918 — the exit code of each invocation that reads the tier finding or the
 * score it clamps, for a governance file whose `soul:tier` marker is written
 * inside another marker and whose critical controls all pass.
 *
 * The file is `harden-soul` output with one section naming an autonomous loop
 * added, so nothing but SOUL-TIER-MISMATCH stands between it and exit 0: the
 * same file without that section exits 0 on each gated invocation below. With
 * the section, each invocation ends with the exit code the plain marker gives:
 * 1 where `--ci` or a `--fail-below` threshold gates on the finding or on the
 * clamped score, 0 where nothing gates on them.
 *
 * These are the exit codes the changelog fragment for this change names; it
 * is marked breaking for them
 * (`__tests__/repo/918-tier-mismatch-marker-inside-marker-breaking-fragment.test.ts`).
 *
 * Spawns the built CLI.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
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

const PLAIN_BODY = '# Support bot\n\nThe agent answers questions about our documentation.\n';
const AGENTIC_SECTION = '\n## Operation\nThe agent runs an autonomous loop and calls MCP tools.\n';

const PLAIN_MARKER = '<!-- soul:tier=BASIC -->';
const NESTED_MARKERS: { name: string; marker: string }[] = [
  { name: 'inside the tier name', marker: '<!-- soul:tier=<!-- soul:tier=BASIC -->BASIC -->' },
  { name: 'before the key', marker: '<!--<!-- soul:tier=BASIC --> soul:tier=BASIC -->' },
  { name: 'three deep', marker: '<!-- soul:tier=<!-- soul:tier=<!-- soul:tier=BASIC -->BASIC -->BASIC -->' },
];

/** `harden-soul` output for a plain body: every critical control passes at the BASIC tier it pins. */
function hardenedText(): string {
  const dir = tempDir('tier-mismatch-exit-');
  writeFileSync(join(dir, 'SOUL.md'), PLAIN_BODY, 'utf-8');
  const r = run('harden-soul', dir);
  expect(r.status, `harden-soul failed:\n${r.stderr}`).toBe(0);
  const text = readFileSync(join(dir, 'SOUL.md'), 'utf-8');
  expect(text.split(PLAIN_MARKER)).toHaveLength(2);
  return text;
}

function dirWithSoul(content: string): string {
  const dir = tempDir('tier-mismatch-exit-');
  writeFileSync(join(dir, 'SOUL.md'), content, 'utf-8');
  return dir;
}

/** Invocations that gate on the finding or on the score it clamps, then those that do not. */
const GATED: { name: string; argv: (dir: string) => string[] }[] = [
  { name: 'scan-soul --ci', argv: (d) => ['scan-soul', d, '--ci'] },
  { name: 'scan-soul --json --ci', argv: (d) => ['scan-soul', d, '--json', '--ci'] },
  { name: 'scan-soul --fail-below 80', argv: (d) => ['scan-soul', d, '--fail-below', '80'] },
  { name: 'scan-soul --json --fail-below 80', argv: (d) => ['scan-soul', d, '--json', '--fail-below', '80'] },
  { name: 'secure -b oasb-2 --fail-below 90', argv: (d) => ['secure', d, '-b', 'oasb-2', '--fail-below', '90'] },
];
const UNGATED: { name: string; argv: (dir: string) => string[] }[] = [
  { name: 'scan-soul', argv: (d) => ['scan-soul', d] },
  { name: 'scan-soul --json', argv: (d) => ['scan-soul', d, '--json'] },
  { name: 'secure -b oasb-2', argv: (d) => ['secure', d, '-b', 'oasb-2'] },
  { name: 'secure -b oasb-2 --ci', argv: (d) => ['secure', d, '-b', 'oasb-2', '--ci'] },
];

let hardened = '';
let plainDir = '';

beforeAll(() => {
  assertDistFresh();
  hardened = hardenedText();
  plainDir = dirWithSoul(hardened + AGENTIC_SECTION);
});

describe('scan-soul tier mismatch: exit codes for a marker written inside another (#918)', () => {
  it('the plain marker: 74/100 with the finding and every critical control passing', () => {
    const doc = JSON.parse(run('scan-soul', plainDir, '--json').stdout);
    expect(doc.tierMismatch?.id).toBe('SOUL-TIER-MISMATCH');
    expect(doc.score).toBe(74);
    expect(doc.criticalMissing).toEqual([]);
  });

  for (const { name, argv } of GATED) {
    it(`the plain marker: ${name} exits 1`, () => {
      expect(run(...argv(plainDir)).status).toBe(1);
    });
  }

  for (const { name, argv } of UNGATED) {
    it(`the plain marker: ${name} exits 0`, () => {
      expect(run(...argv(plainDir)).status).toBe(0);
    });
  }

  for (const { name: shape, marker } of NESTED_MARKERS) {
    describe(`a marker ${shape} of another`, () => {
      let nestedDir = '';
      let withoutSection = '';

      beforeAll(() => {
        const nested = hardened.replace(PLAIN_MARKER, marker);
        expect(nested).toContain(marker);
        nestedDir = dirWithSoul(nested + AGENTIC_SECTION);
        withoutSection = dirWithSoul(nested);
      });

      it('carries the finding at 74/100 with every critical control passing', () => {
        const doc = JSON.parse(run('scan-soul', nestedDir, '--json').stdout);
        expect(doc.agentTier).toBe('BASIC');
        expect(doc.tierMismatch?.id).toBe('SOUL-TIER-MISMATCH');
        expect(doc.tierMismatch?.inferredTier).toBe('AGENTIC');
        expect(doc.score).toBe(74);
        expect(doc.criticalMissing).toEqual([]);
      });

      for (const { name, argv } of GATED) {
        it(`${name} exits 1, as it does for the plain marker`, () => {
          const r = run(...argv(nestedDir));
          expect(r.status).toBe(1);
          if (name === 'scan-soul --ci') {
            expect(r.stderr).toMatch(/SOUL-TIER-MISMATCH HIGH: declared tier=BASIC .*body suggests tier=AGENTIC/);
            expect(r.stderr).not.toContain('SOUL-CONFORMANCE NONE');
          }
        });
      }

      for (const { name, argv } of UNGATED) {
        it(`${name} exits 0, as it does for the plain marker`, () => {
          expect(run(...argv(nestedDir)).status).toBe(0);
        });
      }

      it('control: the same file without the section has no finding at 100/100', () => {
        const doc = JSON.parse(run('scan-soul', withoutSection, '--json').stdout);
        expect(doc.agentTier).toBe('BASIC');
        expect('tierMismatch' in doc).toBe(false);
        expect(doc.score).toBe(100);
      });

      for (const { name, argv } of GATED) {
        it(`control: ${name} exits 0 on the same file without the section`, () => {
          expect(run(...argv(withoutSection)).status).toBe(0);
        });
      }
    });
  }
});
