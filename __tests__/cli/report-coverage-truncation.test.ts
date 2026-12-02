/**
 * #926 — the SARIF and HTML report files name every coverage cap that bit.
 *
 * `secure --json` carries `coverage.truncations` and the terminal coverage
 * line counts a capped category as `partial`; `-f sarif` and `-f html` carried
 * neither, so a clean report file over a tree past a file cap read as a clean
 * result for the whole tree.
 *
 * Fixture: SOUL-OVERRIDE-001 reads at most 20 prompt-builder files. The `over`
 * tree holds 21, the `at` tree exactly 20. Fixed names, fixed contents.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFreshIfPresent, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { reportTruncations, truncationSentence } from '../../src/output/coverage-disclosure';

beforeAll(assertDistFreshIfPresent);

const LAYER = 'soul-override-prompts';
const roots: string[] = [];

function buildTree(prompts: number): string {
  const root = tempDir('hma-926-');
  roots.push(root);
  fs.mkdirSync(path.join(root, 'prompts'));
  for (let i = 0; i < prompts; i++) {
    const n = String(i).padStart(3, '0');
    fs.writeFileSync(path.join(root, 'prompts', `system-prompt-${n}.ts`), `export const p${i} = 'be helpful';\n`);
  }
  fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({ name: 'hma-926', version: '1.0.0' }));
  return root;
}

function run(cwd: string, args: string[]): string {
  const r = spawnSync(process.execPath, [CLI, ...args], {
    cwd,
    encoding: 'utf8',
    timeout: 240_000,
    maxBuffer: 64 * 1024 * 1024,
    env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: tempDir('hma-home-') },
  });
  return r.stdout ?? '';
}

const jsonOf = (s: string) => JSON.parse(s.slice(s.search(/[[{]/)));

afterAll(() => {
  for (const r of roots) {
    try { fs.rmSync(r, { recursive: true, force: true }); } catch { /* best effort */ }
  }
});

describe('#926 report files on a tree past a file cap', () => {
  let root: string;
  beforeAll(() => { root = buildTree(21); });

  it('SARIF carries the cap in run.properties.truncations, as --json records it', () => {
    const sarif = jsonOf(run(root, ['secure', '.', '-f', 'sarif']));
    const truncations = sarif.runs[0].properties?.truncations;
    expect(truncations, 'run.properties.truncations missing').toBeDefined();
    const capped = truncations.filter((t: { layer: string }) => t.layer === LAYER);
    expect(capped).toEqual([
      {
        layer: LAYER,
        cap: 20,
        prefixes: ['SOUL-OVERRIDE'],
        reason: 'read at most 20 prompt-builder files — 1 file not read',
      },
    ]);
    const json = jsonOf(run(root, ['secure', '.', '--json']));
    expect(json.coverage.truncations.filter((t: { layer: string }) => t.layer === LAYER)).toEqual(capped);
  }, 300_000);

  it('HTML carries a coverage line and names the cap', () => {
    const html = run(root, ['secure', '.', '-f', 'html']);
    expect(html).toContain('<h2>Coverage</h2>');
    expect(html).toMatch(/Coverage: partial\. \d+ file caps? stopped this scan short of the whole tree/);
    expect(html).toContain(`<code>${LAYER}</code>`);
    expect(html).toContain('<code>SOUL-OVERRIDE</code>');
    expect(html).toContain('read at most 20 prompt-builder files — 1 file not read');
  }, 300_000);
});

describe('#926 report files on a tree exactly at the cap', () => {
  let root: string;
  beforeAll(() => { root = buildTree(20); });

  it('SARIF records no truncation for a cap that dropped nothing', () => {
    const sarif = jsonOf(run(root, ['secure', '.', '-f', 'sarif']));
    const truncations = sarif.runs[0].properties?.truncations ?? [];
    expect(truncations.filter((t: { layer: string }) => t.layer === LAYER)).toEqual([]);
  }, 300_000);

  it('HTML names no cap that dropped nothing', () => {
    const html = run(root, ['secure', '.', '-f', 'html']);
    expect(html).toContain('HackMyAgent Security Report');
    expect(html).not.toContain(LAYER);
  }, 300_000);
});

describe('reportTruncations', () => {
  const ledger = [{ layer: 'nemo-source', cap: 100, prefixes: ['NEMO'], reason: 'capped at 100 files per extension — 3 source files not read' }];

  it('keeps every ledger record and adds the semantic cap only when it bit', () => {
    expect(reportTruncations(ledger, { truncated: false, compiled: 12, prefixes: ['CRED'] })).toEqual(ledger);
    expect(reportTruncations(ledger, { truncated: true, compiled: 200, prefixes: ['CRED'] })).toEqual([
      ...ledger,
      {
        layer: 'semantic',
        cap: 200,
        prefixes: ['CRED'],
        reason: 'semantic pass capped at 200 files — source beyond the cap was not compiled',
      },
    ]);
  });

  it('returns nothing for a run with no record and no semantic cap', () => {
    expect(reportTruncations(undefined)).toEqual([]);
    expect(truncationSentence([])).toBeUndefined();
  });

  it('counts the caps in the coverage line', () => {
    expect(truncationSentence(ledger)).toMatch(/^Coverage: partial\. 1 file cap stopped/);
    expect(truncationSentence([...ledger, ...ledger])).toMatch(/^Coverage: partial\. 2 file caps stopped/);
  });
});
