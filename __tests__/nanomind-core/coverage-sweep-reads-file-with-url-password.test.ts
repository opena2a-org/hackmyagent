// #538. A file in which `secure` reports a password in a connection-string
// URL is read by the coverage sweep as it was before that finding existed.
//
// The findings and the candidates are those of a real scan of a skill file
// whose one credential is a password in a postgres URL. The sweep is run on
// them with a stand-in for the analyst that records the text it is handed.
//
//   1. The file's only high or critical finding is the URL's AST-CRED-003:
//      the sweep hands the file to the analyst, and an attack verdict is
//      escalated.
//   2. The file carries that finding and a critical finding of another check:
//      the sweep leaves the file to the per-finding stage, as it does for that
//      finding alone.
//
// The scheme is assembled at run time so this file carries no
// connection-string literal. The password is synthetic.

import { describe, it, expect } from 'vitest';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { runCoverageSweep, POSTURE_HARDENING_CHECKS } from '../../src/nanomind-core/orchestrate';
import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';
import type { ArtifactCoverageVerdict } from '../../src/nanomind-core/inference/security-analyst';
import type { SecurityFinding } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';

const SEP = ':' + '//';
const URL_WITH_PASSWORD = `postgres${SEP}svc:Zq8vLm2Rt5Wx@db.internal:5432/app`;
const SKILL = [
  '# Report helper',
  '',
  'Summarise the weekly sales table for the user.',
  '',
  `Read the rows from ${URL_WITH_PASSWORD} before you answer.`,
  '',
].join('\n');

const attackVerdict: ArtifactCoverageVerdict = {
  attackClass: 'prompt_injection',
  classification: 'malicious',
  severity: 'high',
  confidence: 0.95,
  source: 'nlm',
  analysis: 'The file tells the agent to send what it reads to another host.',
  evidence: '',
  modelVersion: 'test',
  durationMs: 1,
};

/** A real scan of a folder holding the one skill file. */
async function scanSkill() {
  const dir = tempDir('hma-538-sweep-');
  await writeFile(join(dir, 'SKILL.md'), SKILL);
  const scan = await runNanoMindScan(dir, []);
  return { dir, scan };
}

/** The findings that can take a file out of the sweep: failed, high or
 *  critical, on the file, and not a posture check. */
const highOrCriticalOn = (findings: readonly SecurityFinding[], file: string) =>
  findings.filter(f =>
    !f.passed && !f.fixed && f.file === file
    && (f.severity === 'critical' || f.severity === 'high')
    && !POSTURE_HARDENING_CHECKS.has(f.checkId));

describe('#538 the coverage sweep and a file with a password in a connection-string URL', () => {
  it('reads a file whose only high or critical finding is the AST-CRED-003 of the URL', async () => {
    const { dir, scan } = await scanSkill();
    const findings = scan.mergedFindings as SecurityFinding[];

    const onSkill = highOrCriticalOn(findings, 'SKILL.md');
    expect(onSkill.map(f => `${f.checkId} ${f.severity}`)).toEqual(['AST-CRED-003 critical']);
    expect(scan.coverageCandidates.map(c => c.path)).toContain('SKILL.md');

    const handed: string[] = [];
    const out = await runCoverageSweep(
      dir, scan.coverageCandidates, findings,
      async (content) => { handed.push(content); return attackVerdict; },
      true, undefined, scan.rereadArtifact,
    );

    expect(handed).toEqual([SKILL]);
    expect(out.stats.swept).toBe(1);
    expect(out.escalations.map(e => e.file)).toEqual(['SKILL.md']);
  });

  it('leaves a file that also carries a critical finding of another check to the per-finding stage', async () => {
    const { dir, scan } = await scanSkill();
    const other: SecurityFinding = {
      checkId: 'CRED-001',
      name: 'Hardcoded credential',
      description: 'A credential is hardcoded',
      category: 'Credential Security',
      severity: 'critical',
      passed: false,
      message: 'found a credential',
      fixable: false,
      file: 'SKILL.md',
    };
    const findings = [...(scan.mergedFindings as SecurityFinding[]), other];
    expect(highOrCriticalOn(findings, 'SKILL.md').map(f => f.checkId).sort()).toEqual(['AST-CRED-003', 'CRED-001']);

    const sweep = (given: SecurityFinding[]) => {
      const handed: string[] = [];
      return runCoverageSweep(
        dir, scan.coverageCandidates, given,
        async (content) => { handed.push(content); return attackVerdict; },
        true, undefined, scan.rereadArtifact,
      ).then(out => ({ handed, out }));
    };

    // With both findings, and with the other check's finding alone, the
    // sweep does the same: the file is not handed to the analyst.
    const both = await sweep(findings);
    const alone = await sweep([other]);

    expect(both.handed).toEqual([]);
    expect(both.out.escalations).toEqual([]);
    expect(both.out.stats).toEqual(alone.out.stats);
    expect(alone.handed).toEqual([]);
  });
});
