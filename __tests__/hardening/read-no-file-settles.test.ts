/**
 * The settled exit and record of a `secure` run that read no file: exit 2 and
 * not measured, unless the run counted a critical or high (exit 1). A run
 * whose semantic pass compiled an artifact, or whose `--scan-history` pass
 * read a commit, has read something and is settled on what it found.
 */
import { describe, it, expect } from 'vitest';
import { readNoFile, settleSecureExit, settledOutcome, outboundAllowed } from '../../src/hardening/settled-outcome';
import type { ScanResult } from '../../src/hardening/security-check';

const coverage = (filesExamined: number) => ({
  filesExamined,
  unreadableInputs: { count: 0, codes: {}, directories: 0 },
});

const low = { checkId: 'GIT-001', name: 'x', severity: 'low', passed: false, message: 'm', category: 'git' };
const critical = { ...low, checkId: 'CRED-001', severity: 'critical' };

function result(over: Record<string, unknown>): ScanResult {
  return { score: 98, maxScore: 100, findings: [], ...over } as unknown as ScanResult;
}

describe('a run that read no file', () => {
  it('settles at 2, not measured, nothing sent', () => {
    const r = result({ coverage: coverage(0), findings: [low] });
    expect(readNoFile(r)).toBe(true);
    expect(settleSecureExit(r)).toBe(2);
    const settled = settledOutcome(r, 2);
    expect(settled.measured).toBe(false);
    expect(settled.verdict).toBeNull();
    expect(outboundAllowed(settled)).toBe(false);
  });

  it('a counted critical keeps exit 1', () => {
    const r = result({ coverage: coverage(0), findings: [critical] });
    expect(settleSecureExit(r)).toBe(1);
    expect(settledOutcome(r, 1).verdict).toBe('fail');
  });

  it('a semantic pass that compiled an artifact has read something', () => {
    const r = result({ coverage: coverage(0), findings: [low] });
    const evidence = { semanticArtifactsRead: 1 };
    expect(readNoFile(r, evidence)).toBe(false);
    expect(settleSecureExit(r, evidence)).toBe(0);
    const settled = settledOutcome(r, 0, evidence);
    expect(settled.measured).toBe(true);
    expect(settled.verdict).toBe('warn');
  });

  it('a history pass that read a commit has read something', () => {
    const r = result({ coverage: coverage(0), history: { commitsScanned: 1, credentialsFound: 0 } });
    expect(readNoFile(r)).toBe(false);
    expect(settleSecureExit(r)).toBe(0);
    expect(settledOutcome(r, 0).measured).toBe(true);
  });

  it('a history pass that read no commit has not', () => {
    const r = result({ coverage: coverage(0), history: { commitsScanned: 0, credentialsFound: 0 } });
    expect(readNoFile(r)).toBe(true);
    expect(settleSecureExit(r)).toBe(2);
  });

  it('one file read is unchanged: exit 0, measured', () => {
    const r = result({ coverage: coverage(1), findings: [low] });
    expect(readNoFile(r)).toBe(false);
    expect(settleSecureExit(r)).toBe(0);
    expect(settledOutcome(r, 0).measured).toBe(true);
    expect(settledOutcome(r, 0).verdict).toBe('warn');
  });

  it('a result with no coverage record is not judged', () => {
    expect(readNoFile(result({}))).toBe(false);
  });
});
