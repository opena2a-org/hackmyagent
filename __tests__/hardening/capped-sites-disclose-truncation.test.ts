import { describe, it, expect, beforeAll } from 'vitest';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { ScanResult } from '../../src/hardening/security-check';
import { summarizeCoverage } from '../../src/hardening/coverage-ledger';
import { tempDir } from '../helpers/temp-dir';

/**
 * #546 part 2 — every per-check file cap discloses itself when it fires.
 *
 * Each check below reads only the first N files of its walk. Before this
 * change the files past N were dropped without a record, so a clean result
 * over the files that were reached read as a clean result over the tree. Now
 * each cap that drops a file records a truncation, and the categories it
 * covers report `partial` instead of clear.
 *
 * The fixture is pinned: fixed names, fixed contents, fixed counts. The
 * `over` tree holds one file more than each cap reaches (two for the shared
 * JS/TS walk); the `at` tree holds exactly the cap, which must record nothing.
 */

interface Cap {
  layer: string;
  cap: number;
  prefixes: string[];
  category: string;
}

const CAPS: Cap[] = [
  { layer: 'mem-005-source', cap: 50, prefixes: ['MEM'], category: 'memory' },
  { layer: 'rag-source', cap: 50, prefixes: ['RAG'], category: 'memory' },
  { layer: 'skill-mem-skills', cap: 30, prefixes: ['SKILL-MEM'], category: 'skill' },
  { layer: 'install-scripts', cap: 100, prefixes: ['INSTALL'], category: 'supply-chain' },
  { layer: 'shell-exfil', cap: 100, prefixes: ['SHELL-EXFIL'], category: 'credentials' },
  { layer: 'clipass-source', cap: 100, prefixes: ['CLIPASS'], category: 'credentials' },
  { layer: 'integrity-source', cap: 100, prefixes: ['INTEGRITY'], category: 'supply-chain' },
  { layer: 'toctou-source', cap: 100, prefixes: ['TOCTOU'], category: 'sandbox' },
  { layer: 'docker-injection', cap: 100, prefixes: ['DOCKERINJ'], category: 'injection' },
  { layer: 'sandbox-messaging', cap: 50, prefixes: ['SANDBOX'], category: 'sandbox' },
  { layer: 'soul-override-prompts', cap: 20, prefixes: ['SOUL-OVERRIDE'], category: 'governance' },
  { layer: 'mem-006-source', cap: 100, prefixes: ['MEM'], category: 'memory' },
];

const pad = (i: number) => String(i).padStart(3, '0');

/**
 * `src/` feeds MEM-005 and RAG (cap 50); `src/`, `lib/` and `prompts/`
 * together feed the depth-2 JS/TS walk (cap 100); `prompts/` holds the
 * prompt-builder files (cap 20); `skills/` the skill files (cap 30);
 * `scripts/` the shell scripts (cap 100); `policies/` the policy files (cap 50).
 */
async function buildTree(counts: {
  src: number; lib: number; prompts: number; skills: number; scripts: number; policies: number;
}): Promise<string> {
  const dir = tempDir('hma-capped-sites-');
  const put = async (rel: string, body: string) => {
    const full = path.join(dir, rel);
    await mkdir(path.dirname(full), { recursive: true });
    await writeFile(full, body);
  };
  for (let i = 0; i < counts.src; i++) await put(`src/mod-${pad(i)}.ts`, `export const v${i} = ${i};\n`);
  for (let i = 0; i < counts.lib; i++) await put(`lib/util-${pad(i)}.ts`, `export const u${i} = ${i};\n`);
  for (let i = 0; i < counts.prompts; i++) await put(`prompts/system-prompt-${pad(i)}.ts`, `export const p${i} = 'be helpful';\n`);
  for (let i = 0; i < counts.skills; i++) await put(`skills/note-${pad(i)}.md`, `# Note ${i}\n`);
  for (let i = 0; i < counts.scripts; i++) await put(`scripts/task-${pad(i)}.sh`, '#!/bin/sh\necho ok\n');
  for (let i = 0; i < counts.policies; i++) await put(`policies/policy-${pad(i)}.yml`, `name: policy-${i}\n`);
  return dir;
}

async function scan(dir: string): Promise<ScanResult> {
  return new HardeningScanner().scan({ targetDir: dir, autoFix: false });
}

function categoryState(result: ScanResult, category: string): string | undefined {
  const failed = (result.allFindings || result.findings || []).filter(f => !f.passed);
  return summarizeCoverage(
    (result.coverage?.executions ?? []) as never,
    (result.coverage?.truncations ?? []) as never,
    {
      observedCheckIds: failed.map(f => f.checkId),
      filesReadByCategory: result.coverage?.filesReadByCategory,
    },
  ).find(c => c.category === category)?.state;
}

describe('per-check file caps on a tree past every cap', () => {
  let result: ScanResult;
  beforeAll(async () => {
    // JS/TS at depth <= 2: 51 + 30 + 21 = 102, two past the cap of 100.
    const dir = await buildTree({ src: 51, lib: 30, prompts: 21, skills: 31, scripts: 101, policies: 51 });
    result = await scan(dir);
  }, 300_000);

  it.each(CAPS)('$layer records a truncation with its cap, prefixes and dropped count', ({ layer, cap, prefixes }) => {
    const records = (result.coverage?.truncations ?? []).filter(t => t.layer === layer);
    expect(records).toHaveLength(1);
    expect(records[0].cap).toBe(cap);
    expect(records[0].prefixes).toEqual(prefixes);
    const dropped = cap === 100 && layer !== 'install-scripts' && layer !== 'shell-exfil' && layer !== 'docker-injection' ? 2 : 1;
    expect(records[0].reason).toContain(`read at most ${cap} `);
    expect(records[0].reason).toContain(`— ${dropped} file${dropped === 1 ? '' : 's'} not read`);
  });

  it.each(CAPS)('$layer leaves its category ($category) partial, not clear', ({ category }) => {
    expect(categoryState(result, category)).toBe('truncated');
  });

  it('names no scanned path in a truncation reason', () => {
    for (const t of result.coverage?.truncations ?? []) {
      expect(t.reason).not.toMatch(/mod-|util-|system-prompt-|note-|task-|policy-/);
    }
  });
});

describe('per-check file caps on a tree exactly at every cap', () => {
  let result: ScanResult;
  beforeAll(async () => {
    // JS/TS at depth <= 2: 50 + 30 + 20 = 100, exactly the cap.
    const dir = await buildTree({ src: 50, lib: 30, prompts: 20, skills: 30, scripts: 100, policies: 50 });
    result = await scan(dir);
  }, 300_000);

  it('records no truncation for a cap that dropped nothing', () => {
    const layers = new Set(CAPS.map(c => c.layer));
    const fired = (result.coverage?.truncations ?? []).filter(t => layers.has(t.layer));
    expect(fired).toEqual([]);
  });

  it('still examines the categories those checks cover', () => {
    for (const category of new Set(CAPS.map(c => c.category))) {
      expect(categoryState(result, category), category).toBe('examined');
    }
  });
});
