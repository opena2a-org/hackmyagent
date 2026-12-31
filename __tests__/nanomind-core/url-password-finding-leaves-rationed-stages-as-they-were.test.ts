// #538. The finding for a password in a connection-string URL takes no part in
// what the two rationed stages of a scan read.
//
// The coverage sweep leaves a file with a high or critical finding to the
// per-finding stage and reads ten of the other files; the per-finding stage
// reads the ten findings of highest severity. Both choose from the merged
// findings. These tests hold that each stage reads, in a scan that reports a
// URL password, what it reads in the same scan without that finding.
//
//   1. A real scan of a tree of fourteen files: one with an npm token, one
//      with only the URL, one with both, eleven with neither. The sweep reads
//      the same ten files as it reads in the tree whose URLs carry no
//      password: the file with only the URL among them, the files with the
//      token not among them, and no other file out of its place.
//   2. One table over every route by which the merge holds the URL's finding
//      (an entry of its own, taken in by the static URL finding of its line,
//      taken in by a static finding of its file and attack class, alone and
//      beside another hardcoded secret, in either order). Each row merges the
//      same findings with and without the URL's finding and runs both stages
//      on the two lists: the sweep is handed the same files, and the
//      per-finding stage the same findings in the same order.
//
// The scheme and the token are assembled at run time so this file carries no
// connection-string or key literal. Every value is synthetic.

import { describe, it, expect, beforeAll } from 'vitest';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import {
  runCoverageSweep,
  runAnalystOnFindingsForTest,
  POSTURE_HARDENING_CHECKS,
} from '../../src/nanomind-core/orchestrate';
import { runNanoMindScan, mergeFindings } from '../../src/nanomind-core/scanner-bridge';
import type { CoverageCandidate } from '../../src/nanomind-core/scanner-bridge';
import { CONNECTION_STRING_PASSWORD_FINDING } from '../../src/nanomind-core/analyzers/capability-analyzer';
import type { ASTFinding } from '../../src/nanomind-core/analyzers/capability-analyzer';
import type { ArtifactCoverageVerdict } from '../../src/nanomind-core/inference/security-analyst';
import type { SecurityFindingDraft, Severity } from '../../src/hardening/security-check';
import { countsAgainstScore } from '../../src/ui/verdict-band';
import { tempDir } from '../helpers/temp-dir';

const SEP = ':' + '//';
const URL_WITH_PASSWORD = `postgres${SEP}svc:Zq8vLm2Rt5Wx@db.internal:5432/app`;
const URL_WITHOUT_PASSWORD = `postgres${SEP}db.internal:5432/app`;
const NPM_TOKEN = 'npm' + '_' + ['Qw3rT7yU1o', 'P5aS9dF2gH', '6jK0lZ4xC8', 'vB3nM7'].join('');

const TOKEN_LINE = `NPM_TOKEN=${NPM_TOKEN}`;
const urlLine = (url: string) => `DATABASE_URL=${url}`;

const benignVerdict: ArtifactCoverageVerdict = {
  attackClass: 'none',
  classification: 'benign',
  severity: 'low',
  confidence: 0.95,
  source: 'nlm',
  analysis: 'Nothing found.',
  evidence: '',
  modelVersion: 'test',
  durationMs: 1,
};

const isUrlFinding = (f: object): boolean =>
  (f as { [CONNECTION_STRING_PASSWORD_FINDING]?: true })[CONNECTION_STRING_PASSWORD_FINDING] === true;

/** The texts the sweep hands the analyst, in order. */
async function sweepHands(
  dir: string,
  candidates: CoverageCandidate[],
  findings: SecurityFindingDraft[],
  reread?: (file: string) => string | undefined,
): Promise<string[]> {
  const handed: string[] = [];
  await runCoverageSweep(
    dir, candidates, findings,
    async (content) => { handed.push(content); return benignVerdict; },
    true, undefined, reread,
  );
  return handed;
}

/** The findings the per-finding stage hands the analyst, in order: the stage
 *  is given what `orchestrateNanoMind` gives it, the failed high and critical
 *  findings that name a file. */
async function analystHands(findings: SecurityFindingDraft[]): Promise<string[]> {
  const significant = findings
    .filter(f => countsAgainstScore(f))
    .filter(f => (f.severity === 'critical' || f.severity === 'high') && !!f.file);
  const handed: string[] = [];
  const record = (async (request: { content: string }) => {
    handed.push(request.content);
    return null;
  }) as unknown as Parameters<typeof runAnalystOnFindingsForTest>[1];
  await runAnalystOnFindingsForTest(significant, record);
  return handed;
}

describe('#538 a scan of a tree where one file holds a token, one only a URL password, one both', () => {
  // Fourteen files. Each says which it is on its first line, so the text the
  // sweep hands the analyst names the file whatever the URL line holds.
  const files = (url: string): Array<[string, string]> => [
    ['a01.md', `# a01\n\n${TOKEN_LINE}\n`],
    ['a02.md', `# a02\n\n${urlLine(url)}\n`],
    ['a03.md', `# a03\n\n${TOKEN_LINE}\n${urlLine(url)}\n`],
    ...Array.from({ length: 11 }, (_, i): [string, string] => {
      const name = `a${String(i + 4).padStart(2, '0')}`;
      return [`${name}.md`, `# ${name}\n\nSummarise the weekly sales table for the user.\n`];
    }),
  ];

  async function scanTree(url: string) {
    const dir = tempDir('hma-538-rationed-');
    for (const [name, content] of files(url)) await writeFile(join(dir, name), content);
    const scan = await runNanoMindScan(dir, []);
    const handed = await sweepHands(dir, scan.coverageCandidates, scan.mergedFindings, scan.rereadArtifact);
    return { scan, handed: handed.map(text => /^# (a\d\d)\n/.exec(text)?.[1] ?? text) };
  }

  it('the sweep reads the ten files it reads when the URLs carry no password', async () => {
    const withPassword = await scanTree(URL_WITH_PASSWORD);
    const without = await scanTree(URL_WITHOUT_PASSWORD);

    // What the scan reports on the three files: the token at high, the URL at
    // critical, and nothing of the URL in the tree without a password.
    const cred003 = (scan: typeof withPassword.scan, file: string) =>
      scan.mergedFindings
        .filter(f => f.file === file && f.checkId === 'AST-CRED-003')
        .map(f => `${f.severity}${isUrlFinding(f) ? ' url' : ''}`)
        .sort();
    expect(cred003(withPassword.scan, 'a01.md')).toEqual(['high']);
    expect(cred003(withPassword.scan, 'a02.md')).toEqual(['critical url']);
    expect(cred003(withPassword.scan, 'a03.md')).toEqual(['critical url', 'high']);
    expect(cred003(without.scan, 'a01.md')).toEqual(['high']);
    expect(cred003(without.scan, 'a02.md')).toEqual([]);
    expect(cred003(without.scan, 'a03.md')).toEqual(['high']);

    // All fourteen files are candidates of one kind, in one order in both
    // scans, so the ten read are the first ten the sweep does not leave out.
    const paths = (scan: typeof withPassword.scan) => scan.coverageCandidates.map(c => c.path);
    expect(paths(withPassword.scan)).toEqual(paths(without.scan));
    expect([...paths(withPassword.scan)].sort()).toEqual(files('').map(([name]) => name).sort());
    expect(new Set(withPassword.scan.coverageCandidates.map(c => c.artifactType)).size).toBe(1);
    const expected = paths(withPassword.scan)
      .map(p => p.replace(/\.md$/, ''))
      .filter(name => name !== 'a01' && name !== 'a03')
      .slice(0, 10);
    expect(expected).toHaveLength(10);

    expect(without.handed).toEqual(expected);
    expect(withPassword.handed).toEqual(expected);
    expect(withPassword.handed).toContain('a02');
    expect(withPassword.handed).not.toContain('a01');
    expect(withPassword.handed).not.toContain('a03');
  }, 240_000);
});

describe('#538 every route by which the merge holds the URL password finding', () => {
  const FILE = 'notes.md';
  const URL_LINE_NUMBER = 4;

  let dir: string;
  let ordinary: ASTFinding;
  let urlFinding: ASTFinding;
  let candidates: CoverageCandidate[];

  beforeAll(async () => {
    // The two semantic findings are the ones a real scan raises on the file.
    dir = tempDir('hma-538-routes-');
    await writeFile(join(dir, FILE), `# notes\n\n${TOKEN_LINE}\n${urlLine(URL_WITH_PASSWORD)}\n`);
    const scan = await runNanoMindScan(dir, []);
    const onFile = scan.astFindings.filter(f => !f.passed && f.file === FILE && f.checkId === 'AST-CRED-003');
    expect(onFile.map(f => `${f.severity} line ${f.line}${isUrlFinding(f) ? ' url' : ''}`).sort())
      .toEqual([`critical line ${URL_LINE_NUMBER} url`, 'high line 3']);
    ordinary = onFile.find(f => !isUrlFinding(f))!;
    urlFinding = onFile.find(isUrlFinding)!;

    // Twelve files the sweep may read, the file of the findings first, so the
    // sweep reading it or not moves which of the others it reads.
    const others = Array.from({ length: 11 }, (_, i) => `c${String(i + 1).padStart(2, '0')}.md`);
    for (const name of others) await writeFile(join(dir, name), `${name}\n`);
    await writeFile(join(dir, FILE), `${FILE}\n`);
    candidates = [FILE, ...others].map((path): CoverageCandidate => ({
      path, artifactType: 'unstructured', provenance: 'sweep-only',
    }));
  }, 120_000);

  const staticFinding = (
    checkId: string, name: string, severity: Severity, more: Partial<SecurityFindingDraft> = {},
  ): SecurityFindingDraft => ({
    checkId,
    name,
    description: `${name}.`,
    category: 'Credential Security',
    severity,
    passed: false,
    message: `${checkId} on ${more.file ?? FILE}`,
    fixable: false,
    file: FILE,
    ...more,
  });
  const staticUrl = (severity: Severity) =>
    staticFinding('SEM-CRED-001', 'Password embedded in URL', severity, { line: URL_LINE_NUMBER });
  const staticSecret = (severity: Severity) =>
    staticFinding('CRED-001', 'Hardcoded credential', severity, { attackClass: 'CRED-HARDCODED' });

  // Twelve high and critical findings on files of their own: more than the
  // per-finding stage reads, so one finding more among them moves one out.
  const fillers: SecurityFindingDraft[] = Array.from({ length: 12 }, (_, i) =>
    staticFinding(`FILL-${String(i + 1).padStart(3, '0')}`, `Filler ${i + 1}`, i % 2 === 0 ? 'high' : 'critical', {
      file: `f${String(i + 1).padStart(2, '0')}.md`,
    }));

  interface Route {
    name: string;
    statics: () => SecurityFindingDraft[];
    semantic: () => ASTFinding[];
    /** Whether the sweep reads the file of the findings, with the URL's finding and without it. */
    sweepReadsFile: boolean;
  }
  const routes: Route[] = [
    {
      name: 'an entry of its own',
      statics: () => [],
      semantic: () => [urlFinding],
      sweepReadsFile: true,
    },
    {
      name: 'taken in by the static URL finding of its line, at medium',
      statics: () => [staticUrl('medium')],
      semantic: () => [urlFinding],
      sweepReadsFile: true,
    },
    {
      name: 'taken in by the static URL finding of its line, at high',
      statics: () => [staticUrl('high')],
      semantic: () => [urlFinding],
      sweepReadsFile: false,
    },
    {
      name: 'taken in by a static finding of its file and attack class, at medium',
      statics: () => [staticSecret('medium')],
      semantic: () => [urlFinding],
      sweepReadsFile: true,
    },
    {
      name: 'taken in by a static finding of its file and attack class, at high',
      statics: () => [staticSecret('high')],
      semantic: () => [urlFinding],
      sweepReadsFile: false,
    },
    {
      name: 'an entry of its own beside another hardcoded secret',
      statics: () => [],
      semantic: () => [ordinary, urlFinding],
      sweepReadsFile: false,
    },
    {
      name: 'taken in by a static finding after another hardcoded secret',
      statics: () => [staticSecret('medium')],
      semantic: () => [ordinary, urlFinding],
      sweepReadsFile: false,
    },
    {
      name: 'taken in by a static finding before another hardcoded secret',
      statics: () => [staticSecret('medium')],
      semantic: () => [urlFinding, ordinary],
      sweepReadsFile: false,
    },
    {
      name: 'taken in by the static URL finding beside a static secret another finding raises',
      statics: () => [staticUrl('medium'), staticSecret('low')],
      semantic: () => [urlFinding, ordinary],
      sweepReadsFile: false,
    },
    {
      name: 'another hardcoded secret alone',
      statics: () => [],
      semantic: () => [ordinary],
      sweepReadsFile: false,
    },
  ];

  /** The findings that take a file out of the sweep before #538: failed, high
   *  or critical, on the file, and not a posture check. */
  const takesFileOut = (findings: SecurityFindingDraft[]) =>
    findings.some(f =>
      f.passed === false && f.file === FILE
      && (f.severity === 'critical' || f.severity === 'high')
      && !POSTURE_HARDENING_CHECKS.has(f.checkId));

  it.each(routes)('$name: both stages read what they read without the URL finding', async (route) => {
    for (const filler of [fillers, []]) {
      const statics = [...route.statics(), ...filler];
      const withUrl = mergeFindings(statics, route.semantic());
      const before = mergeFindings(statics, route.semantic().filter(f => !isUrlFinding(f)));

      // The row is what it says: the list without the URL's finding leaves
      // the file to the sweep, or does not, as the row states.
      expect(takesFileOut(before)).toBe(!route.sweepReadsFile);

      // The sweep: the same ten files, the file of the findings among them
      // or not as before.
      const sweptWithUrl = await sweepHands(dir, candidates, withUrl);
      const sweptBefore = await sweepHands(dir, candidates, before);
      expect(sweptBefore).toHaveLength(10);
      expect(sweptBefore.includes(`${FILE}\n`)).toBe(route.sweepReadsFile);
      expect(sweptWithUrl).toEqual(sweptBefore);

      // The per-finding stage: the findings it read before, first and in
      // their order. With ten or more of them it reads those and no other.
      const readWithUrl = await analystHands(withUrl);
      const readBefore = await analystHands(before);
      expect(readBefore).toHaveLength(Math.min(10, readBefore.length));
      expect(readWithUrl.slice(0, readBefore.length)).toEqual(readBefore);
      if (readBefore.length === 10) expect(readWithUrl).toEqual(readBefore);
    }
  });

  it('a merged list that is merged again is read as the list merged twice without the URL finding', async () => {
    const statics = [staticSecret('medium'), ...fillers];
    const withUrl = mergeFindings(mergeFindings(statics, [urlFinding]), [ordinary]);
    const before = mergeFindings(mergeFindings(statics, []), [ordinary]);
    expect(takesFileOut(before)).toBe(true);
    expect(await sweepHands(dir, candidates, withUrl)).toEqual(await sweepHands(dir, candidates, before));
    expect(await analystHands(withUrl)).toEqual(await analystHands(before));
  });

  it('the per-finding stage reads the URL finding where a place among the ten is left', async () => {
    const read = await analystHands(mergeFindings([], [urlFinding]));
    expect(read).toHaveLength(1);
    expect(read[0]).toContain('Connection string password: [REDACTED]');
    expect(read[0]).toContain(`File: ${FILE}`);
  });
});
