/**
 * OASB-1 control 5.1 (No Hardcoded Credentials) maps CRED-001, the scanner's
 * plaintext-credential record, as its audit step 5 expects. A report whose
 * only failing credential record is CRED-001 fails the control.
 */
import { describe, it, expect } from 'vitest';
import { OASB_1_CATEGORIES } from '../../src/benchmarks/oasb-1';
import { generateBenchmarkReport } from '../../src/benchmarks/benchmark-report';
import type { SecurityFinding } from '../../src/hardening/scanner';

const control51 = OASB_1_CATEGORIES.flatMap((c) => c.controls).find((c) => c.id === '5.1')!;

function record(over: Partial<SecurityFinding> & { checkId: string }): SecurityFinding {
  return {
    name: 'Exposed Credential',
    description: 'GitHub Token found in plaintext',
    category: 'credentials',
    severity: 'critical',
    passed: true,
    message: 'x',
    fixable: false,
    ...over,
  } as SecurityFinding;
}

function result(findings: SecurityFinding[]) {
  const report = generateBenchmarkReport(findings, 'L1');
  const ctrl = report.categories.flatMap((c) => c.controls).find((c) => c.controlId === '5.1');
  if (!ctrl) throw new Error('control 5.1 not in report');
  return ctrl;
}

describe('OASB-1 control 5.1 maps CRED-001', () => {
  it('is the automated, scored L1 control "No Hardcoded Credentials" and lists CRED-001', () => {
    expect(control51).toBeDefined();
    expect(control51.name).toBe('No Hardcoded Credentials');
    expect(control51.level).toBe('L1');
    expect(control51.scored).toBe(true);
    expect(control51.verification).toBe('automated');
    expect(control51.checkIds).toContain('CRED-001');
  });

  it('the audit text names CRED-001, and every check it names is mapped', () => {
    const named = control51.audit.match(/\bCRED-\d{3}\b/g) ?? [];
    expect(named).toContain('CRED-001');
    for (const id of named) expect(control51.checkIds).toContain(id);
  });

  it('a lone failing CRED-001 record fails 5.1, with the file and line cited', () => {
    const ctrl = result([
      record({ checkId: 'CRED-001', passed: false, file: 'config.yaml', line: 4 }),
    ]);
    expect(ctrl.status).toBe('failed');
    expect(ctrl.failingRecords).toEqual([{ checkId: 'CRED-001', file: 'config.yaml', line: 4 }]);
    expect(ctrl.findings).toHaveLength(1);
    expect(ctrl.findings[0]).toMatch(/^CRED-001: .*\(config\.yaml:4\)$/);
  });

  it('a failing CRED-001 record fails 5.1 even when every other mapped check passed', () => {
    const others = control51.checkIds
      .filter((id) => id !== 'CRED-001')
      .map((checkId) => record({ checkId, passed: true }));
    const ctrl = result([
      ...others,
      record({ checkId: 'CRED-001', passed: false, file: '.claude/settings.json', line: 1 }),
    ]);
    expect(ctrl.status).toBe('failed');
    expect(ctrl.failingRecords.map((r) => r.checkId)).toEqual(['CRED-001']);
  });

  it('a passing CRED-001 record beside passing mapped checks leaves 5.1 passed', () => {
    const ctrl = result(control51.checkIds.map((checkId) => record({ checkId, passed: true })));
    expect(ctrl.status).toBe('passed');
    expect(ctrl.failingRecords).toEqual([]);
  });
});
