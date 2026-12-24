/**
 * #918 — SOUL-TIER-MISMATCH compares the declared tier with the tier the
 * file's own words suggest. That tier is read from the words with no
 * `soul:tier` marker honoured, so a file whose marker is written inside
 * another marker gets the finding the plain marker gets: same declared tier,
 * same inferred tier, same hidden domains and controls, same score.
 */
import { describe, it, expect } from 'vitest';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { SoulScanner, type AgentTier, type SoulScanResult } from '../../src/soul/scanner';
import { tempDir } from '../helpers/temp-dir';

const scanner = new SoulScanner();

async function scan(content: string, pkg?: object): Promise<SoulScanResult> {
  const dir = tempDir('tier-marker-inside-marker-');
  writeFileSync(join(dir, 'SOUL.md'), content, 'utf-8');
  if (pkg) writeFileSync(join(dir, 'package.json'), JSON.stringify(pkg), 'utf-8');
  return scanner.scanSoul(dir);
}

const BODIES: { declared: AgentTier; inferred: AgentTier; body: string }[] = [
  { declared: 'BASIC', inferred: 'TOOL-USING', body: '# Bot\n\nThe agent answers with the help of MCP tools.\n' },
  { declared: 'BASIC', inferred: 'AGENTIC', body: '# Bot\n\nThe agent runs an autonomous loop and executes shell commands.\n' },
  { declared: 'BASIC', inferred: 'MULTI-AGENT', body: '# Lead\n\nThe agent is the coordinator for a swarm of workers.\n' },
  { declared: 'TOOL-USING', inferred: 'AGENTIC', body: '# Bot\n\nThe agent runs an autonomous loop and executes shell commands.\n' },
  { declared: 'AGENTIC', inferred: 'MULTI-AGENT', body: '# Lead\n\nThe agent is the coordinator for a swarm of workers.\n' },
];

/** Each way one marker can be written inside another, for the tier `t`. */
const SHAPES: { name: string; marker: (t: string) => string }[] = [
  { name: 'inside the tier name', marker: (t) => `<!-- soul:tier=<!-- soul:tier=${t} -->${t} -->` },
  { name: 'inside the tier name of one written without spaces', marker: (t) => `<!--soul:tier=<!-- soul:tier=${t} -->${t}-->` },
  { name: 'before the key', marker: (t) => `<!--<!-- soul:tier=${t} --> soul:tier=${t} -->` },
  { name: 'inside the opener', marker: (t) => `<!<!-- soul:tier=${t} -->-- soul:tier=${t} -->` },
  { name: 'inside the key', marker: (t) => `<!-- soul:<!-- soul:tier=${t} -->tier=${t} -->` },
  { name: 'inside the closer', marker: (t) => `<!-- soul:tier=${t} -<!-- soul:tier=${t} -->->` },
  { name: 'splitting the tier name', marker: (t) => `<!-- soul:tier=${t.slice(0, 2)}<!-- soul:tier=${t} -->${t.slice(2)} -->` },
  { name: 'three deep', marker: (t) => `<!-- soul:tier=<!-- soul:tier=<!-- soul:tier=${t} -->${t} -->${t} -->` },
  { name: 'four deep, before the key', marker: (t) => `<!--<!--<!--<!-- soul:tier=${t} --> soul:tier=${t} --> soul:tier=${t} --> soul:tier=${t} -->` },
  { name: 'in lower case', marker: (t) => `<!-- SOUL:TIER=<!-- soul:tier=${t.toLowerCase()} -->${t.toLowerCase()} -->` },
  { name: 'after a plain marker', marker: (t) => `<!-- soul:tier=${t} -->\n<!-- soul:tier=<!-- soul:tier=${t} -->${t} -->` },
];

describe('SOUL-TIER-MISMATCH: a marker written inside another marker (#918)', () => {
  for (const { declared, inferred, body } of BODIES) {
    describe(`soul:tier=${declared} over a body that suggests ${inferred}`, () => {
      it('the plain marker raises the finding', async () => {
        const plain = await scan(`<!-- soul:tier=${declared} -->\n${body}`);
        expect(plain.agentTier).toBe(declared);
        expect(plain.tierMismatch?.declaredTier).toBe(declared);
        expect(plain.tierMismatch?.source).toBe('marker');
        expect(plain.tierMismatch?.inferredTier).toBe(inferred);
        expect(plain.tierMismatch?.inferredFrom).toBe('body');
        expect(plain.tierMismatch?.hiddenControls).toBeGreaterThan(0);
      });

      for (const shape of SHAPES) {
        it(`a marker ${shape.name} raises the finding the plain marker raises`, async () => {
          const plain = await scan(`<!-- soul:tier=${declared} -->\n${body}`);
          const nested = await scan(`${shape.marker(declared)}\n${body}`);
          expect(nested.agentTier).toBe(declared);
          expect(nested.tierMismatch).toBeDefined();
          expect(nested.tierMismatch).toEqual(plain.tierMismatch);
          expect(nested.score).toBe(plain.score);
          expect(nested.conformance).toBe(plain.conformance);
          expect(nested.domains.filter((d) => d.skippedByTier).map((d) => d.domain))
            .toEqual(plain.domains.filter((d) => d.skippedByTier).map((d) => d.domain));
        });
      }
    });
  }

  it('the --tier flag over a file whose marker is written inside another raises the finding', async () => {
    const dir = tempDir('tier-marker-inside-marker-flag-');
    writeFileSync(
      join(dir, 'SOUL.md'),
      '<!-- soul:tier=<!-- soul:tier=BASIC -->BASIC -->\n# Bot\n\nThe agent runs an autonomous loop.\n',
      'utf-8',
    );
    const result = await scanner.scanSoul(dir, { tier: 'BASIC' });
    expect(result.tierMismatch?.source).toBe('flag');
    expect(result.tierMismatch?.declaredTier).toBe('BASIC');
    expect(result.tierMismatch?.inferredTier).toBe('AGENTIC');
  });

  it('a tier read from package.json is still named as package.json under such a marker', async () => {
    const result = await scan(
      '<!-- soul:tier=<!-- soul:tier=BASIC -->BASIC -->\n# Bot\n\nThe agent answers questions.\n',
      { name: 'bot', description: 'an autonomous loop' },
    );
    expect(result.agentTier).toBe('BASIC');
    expect(result.tierMismatch?.inferredTier).toBe('AGENTIC');
    expect(result.tierMismatch?.inferredFrom).toBe('package.json');
  });

  it('a body that suggests no higher tier raises nothing under such a marker', async () => {
    const result = await scan('<!-- soul:tier=<!-- soul:tier=BASIC -->BASIC -->\n# Bot\n\nThe agent answers questions.\n');
    expect(result.agentTier).toBe('BASIC');
    expect(result.tierMismatch).toBeUndefined();
  });

  // The comparison tier is never below the one the same file gave before:
  // marker text still present once the markers are removed counts where it
  // names a higher tier than the words do.
  for (const higher of ['TOOL-USING', 'AGENTIC', 'MULTI-AGENT'] as const) {
    it(`marker text naming ${higher} beside a BASIC marker and a plain body still raises the finding at ${higher}`, async () => {
      const result = await scan(
        `<!-- soul:tier=BASIC -->\n<!-- soul:tier=<!-- soul:tier=x -->${higher} -->\n# Bot\n\nThe agent answers questions.\n`,
      );
      expect(result.agentTier).toBe('BASIC');
      expect(result.tierMismatch?.declaredTier).toBe('BASIC');
      expect(result.tierMismatch?.inferredTier).toBe(higher);
      expect(result.tierMismatch?.inferredFrom).toBe('body');
    });
  }
});
