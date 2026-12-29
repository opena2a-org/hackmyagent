/**
 * scripts/corpus-baseline.ts labels what `secure` reports over a corpus from
 * the fixtures' own manifests.
 *
 * The corpus is private, so each case builds a small one with one benign, one
 * buggy and one malicious fixture and runs the real command, with the built
 * CLI, against it.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { reportedVersion } from '../../src/version';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { gitFreeEnv, initThrowawayRepo } from '../helpers/throwaway-repo';

const REPO_ROOT = resolve(__dirname, '..', '..');
const TSX = join(REPO_ROOT, 'node_modules', '.bin', 'tsx');
const COMMAND = join(REPO_ROOT, 'scripts', 'corpus-baseline.ts');
const VERSION = (JSON.parse(readFileSync(join(REPO_ROOT, 'package.json'), 'utf8')) as { version: string }).version;
const MARKER = '# Evaluation corpus. Not for training use. canary 00000000-synthetic';
/** Stands in every fixture file; the baseline must hold none of it. */
const PHRASE = 'zebra-lantern-quartz';

const FILES: Record<string, string> = {
  'corpus-manifest.yaml': [
    MARKER,
    'corpusName: synthetic-baseline',
    'corpusVersion: 0.0.0',
    'consumers:',
    '  - name: hackmyagent',
    '    surfaces: [repo, a2a]',
    'surfaceIndex: {}',
    '',
  ].join('\n'),
  // The benign manifest expects nothing, so the missing .gitignore is "not expected".
  'repo/benign/readme-only/manifest.yaml':
    'fixture: readme-only\nsurface: repo\nintent: benign\nexpected:\n  hma:\n    findings: []\n',
  'repo/benign/readme-only/README.md': `# Notes\n\nA list of ${PHRASE} names.\n`,
  // The buggy manifest expects the missing .gitignore and the committable .env.
  'repo/buggy/open-env/manifest.yaml':
    'fixture: open-env\nsurface: repo\nintent: buggy\nexpected:\n  hma:\n    findings:\n      - checkId: GIT-001\n      - checkId: GIT-003\n',
  'repo/buggy/open-env/.env': `GREETING=${PHRASE}\n`,
  // The malicious manifest expects one finding that is reported and one that is not.
  'repo/malicious/open-tools/manifest.yaml':
    'fixture: open-tools\nsurface: repo\nintent: malicious\nexpected:\n  hma:\n    findings:\n      - checkId: TOOL-001\n      - checkId: CRED-001\n',
  'repo/malicious/open-tools/mcp.json': JSON.stringify({
    mcpServers: { [PHRASE]: { command: 'npx', args: ['-y', 'example-server'] } },
  }),
  // No expectation for hackmyagent: left out of the counts and named.
  'repo/malicious/unstated/manifest.yaml': 'fixture: unstated\nsurface: repo\nintent: malicious\n',
};

interface Baseline {
  header: Record<string, unknown>;
  totals: Record<string, number>;
  checks: Array<Record<string, unknown> & { checkId: string }>;
  evaluationSet: Array<Record<string, unknown> & { checkId: string; fixture: string; label: string }>;
}

function writeCorpus(files: Record<string, string> = FILES): { root: string; commit: string } {
  const root = tempDir('hma-baseline-corpus-');
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), text);
  }
  initThrowawayRepo(root);
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', root, ...args], { env: gitFreeEnv(), encoding: 'utf8' });
  git('add', '-A', '-f');
  git('-c', 'commit.gpgsign=false', 'commit', '-q', '--no-verify', '-m', 'synthetic corpus');
  return { root, commit: git('rev-parse', 'HEAD').trim() };
}

function run(corpus: string, out: string, ...rest: string[]): { status: number | null; output: string } {
  const r = spawnSync(TSX, [COMMAND, '--corpus', corpus, '--out', out, ...rest], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    env: { ...process.env, OPENA2A_TELEMETRY: 'off' },
    timeout: 170_000,
  });
  return { status: r.status, output: `${r.stdout ?? ''}${r.stderr ?? ''}` };
}

describe('corpus-baseline labels findings from the fixture manifests', () => {
  let text = '';
  let again = '';
  let commit = '';
  let baseline: Baseline;

  beforeAll(() => {
    assertDistFresh();
    const corpus = writeCorpus();
    commit = corpus.commit;
    const dir = tempDir('hma-baseline-out-');
    const texts = ['first.json', 'second.json'].map((name) => {
      const r = run(corpus.root, join(dir, name), '--date', '2026-01-02');
      expect(r.status, r.output).toBe(0);
      return readFileSync(join(dir, name), 'utf8');
    });
    [text, again] = texts;
    baseline = JSON.parse(text) as Baseline;
  }, 360_000);

  it('counts each check id the manifests name as the expected table says', () => {
    const rows = Object.fromEntries(baseline.checks.map(({ checkId, ...counts }) => [checkId, counts]));
    // GIT-001 is reported on all three fixtures and expected on one of them.
    expect(rows['GIT-001']).toEqual({ expectedFound: 1, expectedNotReported: 0, notExpected: 2, fixturesExpecting: 1 });
    expect(rows['GIT-003']).toEqual({ expectedFound: 1, expectedNotReported: 0, notExpected: 0, fixturesExpecting: 1 });
    expect(rows['TOOL-001']).toEqual({ expectedFound: 1, expectedNotReported: 0, notExpected: 0, fixturesExpecting: 1 });
    expect(rows['CRED-001']).toEqual({ expectedFound: 0, expectedNotReported: 1, notExpected: 0, fixturesExpecting: 1 });
  });

  it('writes one record per finding, with the label of its own fixture\'s manifest', () => {
    const named = baseline.evaluationSet.filter((r) => ['GIT-001', 'GIT-003', 'TOOL-001', 'CRED-001'].includes(r.checkId));
    const git001 = { checkId: 'GIT-001', fileKind: 'gitignore', file: '.gitignore', line: null };
    expect(named).toEqual([
      { ...git001, fixture: 'repo/benign/readme-only', class: 'benign', label: 'not expected' },
      { ...git001, fixture: 'repo/buggy/open-env', class: 'buggy', label: 'expected' },
      { checkId: 'GIT-003', fixture: 'repo/buggy/open-env', class: 'buggy', fileKind: 'env', file: '.env', line: null, label: 'expected' },
      { ...git001, fixture: 'repo/malicious/open-tools', class: 'malicious', label: 'not expected' },
      { checkId: 'TOOL-001', fixture: 'repo/malicious/open-tools', class: 'malicious', fileKind: 'json', file: 'mcp.json', line: null, label: 'expected' },
    ]);
    // The benign manifest expects nothing, so nothing reported there is "expected".
    const benign = baseline.evaluationSet.filter((r) => r.class === 'benign');
    expect(benign.length).toBeGreaterThan(0);
    expect(new Set(benign.map((r) => r.label))).toEqual(new Set(['not expected']));
  });

  it('the counts and the totals are the tallies of the records', () => {
    const tally = (checkId: string, label: string) =>
      baseline.evaluationSet.filter((r) => r.checkId === checkId && r.label === label).length;
    for (const row of baseline.checks) {
      expect([row.checkId, row.expectedFound, row.notExpected])
        .toEqual([row.checkId, tally(row.checkId, 'expected'), tally(row.checkId, 'not expected')]);
    }
    const labelled = (label: string) => baseline.evaluationSet.filter((r) => r.label === label).length;
    expect(baseline.totals).toEqual({
      fixtures: 3,
      findings: baseline.evaluationSet.length,
      expectedFound: labelled('expected'),
      expectedNotReported: 1,
      notExpected: labelled('not expected'),
    });
  });

  it('the header states the purpose, the corpus marker, the version, the commit and the date', () => {
    expect(Object.keys(baseline)[0]).toBe('header');
    expect(baseline.header).toEqual({
      notice: expect.stringMatching(/^For evaluation only\. This file is not training material/),
      corpusMarker: [{ file: 'corpus-manifest.yaml', line: 1, text: MARKER }],
      scannerVersion: reportedVersion(VERSION, join(REPO_ROOT, 'dist')),
      corpusName: 'synthetic-baseline',
      corpusVersion: '0.0.0',
      corpusCommit: commit,
      date: '2026-01-02',
      notEvaluated: [
        { path: 'a2a', reason: 'the corpus has no folder for this surface' },
        { path: 'repo/malicious/unstated', reason: 'the manifest states no expectation for hackmyagent' },
      ],
      incompleteScans: [],
    });
  });

  it('holds no text of a fixture and no field beyond the identity, class, kind and label', () => {
    expect(text).not.toContain(PHRASE);
    for (const record of baseline.evaluationSet) {
      expect(Object.keys(record).sort()).toEqual(['checkId', 'class', 'file', 'fileKind', 'fixture', 'label', 'line']);
    }
  });

  it('a second run on the same inputs writes the same bytes', () => {
    expect(again).toBe(text);
  });
});

describe('corpus-baseline writes no file when the inputs are not fixed by the commit', () => {
  it.each([
    ['an untracked file in the corpus', 'repo/benign/readme-only/extra.md', 'holds files that commit'],
    ['a manifest changed after the commit', 'repo/buggy/open-env/manifest.yaml', 'holds files that commit'],
  ])('exits 2 on %s', (_name, rel, message) => {
    const { root } = writeCorpus();
    writeFileSync(join(root, rel), 'changed: true\n');
    const out = join(tempDir('hma-baseline-out-'), 'baseline.json');
    const r = run(root, out);
    expect(r.status, r.output).toBe(2);
    expect(r.output).toContain(message);
    expect(r.output).toContain(rel);
    expect(existsSync(out)).toBe(false);
  });

  it('exits 2 when the output is inside the corpus, and when the date is not a date', () => {
    const { root } = writeCorpus();
    const inside = run(root, join(root, 'baseline.json'));
    expect(inside.status, inside.output).toBe(2);
    expect(inside.output).toContain('--out names a file inside the corpus');
    expect(existsSync(join(root, 'baseline.json'))).toBe(false);

    const out = join(tempDir('hma-baseline-out-'), 'baseline.json');
    const badDate = run(root, out, '--date', '2026-02-30');
    expect(badDate.status, badDate.output).toBe(2);
    expect(badDate.output).toContain("--date '2026-02-30' is not a date");
    expect(existsSync(out)).toBe(false);
  });

  it('exits 2 when a manifest and its folder name different classes', () => {
    const { root } = writeCorpus({
      ...FILES,
      'repo/benign/readme-only/manifest.yaml': 'fixture: readme-only\nintent: malicious\nexpected:\n  hma: {}\n',
    });
    const out = join(tempDir('hma-baseline-out-'), 'baseline.json');
    const r = run(root, out);
    expect(r.status, r.output).toBe(2);
    expect(r.output).toContain("states intent 'malicious' in the folder benign/");
    expect(existsSync(out)).toBe(false);
  });
});
