/**
 * `mergeFindings` shows one issue once: a semantic finding that shares a file
 * and an attack class with a static finding is not added beside it. The
 * static finding now names the semantic check and counts its findings in
 * `alsoReportedBy`, so the result says which other check found the issue.
 *
 * This suite holds, at the merge:
 *
 *  - one static and one semantic finding of the same file and attack class
 *    give one finding, which names the semantic check with the count 1;
 *  - two semantic checks taken into one static finding are both named, each
 *    with its own count;
 *  - a static record that is not applicable, or has no pass state, takes
 *    nothing in and names nothing;
 *  - a finding that took nothing in is the finding it was, with no such field;
 *  - which findings are joined, their order and their severities are what
 *    they were: the field is the only difference;
 *  - the field holds check ids and counts only, and no part of a value placed
 *    in the semantic finding's text.
 */
import { describe, it, expect } from 'vitest';

import { mergeFindings } from '../../src/nanomind-core/scanner-bridge';
import { alsoReportedByPhrase, withAlsoReportedBy } from '../../src/hardening/also-reported-by';
import { emitFinding } from '../../src/hardening/finding-emit';
import { generateBenchmarkReport } from '../../src/benchmarks/benchmark-report';
import { getControlsForLevel } from '../../src/benchmarks/oasb-1';
import type { SecurityFinding, SecurityFindingDraft } from '../../src/hardening/security-check';
import type { ASTFinding } from '../../src/nanomind-core/analyzers/capability-analyzer';

function staticFinding(overrides: Partial<SecurityFindingDraft> = {}): SecurityFindingDraft {
  return {
    checkId: 'CRED-001',
    name: 'Hardcoded Credential',
    description: 'Found hardcoded credential in source',
    category: 'Credential Security',
    severity: 'medium',
    passed: false,
    message: 'A credential value is written in this file',
    fixable: true,
    file: 'config.json',
    attackClass: 'CRED-HARVEST',
    ...overrides,
  };
}

function semanticFinding(overrides: Partial<ASTFinding> = {}): ASTFinding {
  return {
    checkId: 'AST-CRED-001',
    name: 'Credential in Non-Env Context',
    description: 'Credential found outside environment file',
    category: 'Credential Security',
    severity: 'critical',
    passed: false,
    message: 'Credential exposure',
    fixable: true,
    file: 'config.json',
    attackClass: 'CRED-HARVEST',
    confidence: 0.9,
    ...overrides,
  };
}

/** The line the text report prints for a finding's check id, without its frame. */
function checkLine(f: Pick<SecurityFinding, 'checkId' | 'alsoReportedBy'>): string {
  const phrase = alsoReportedByPhrase(f.alsoReportedBy);
  return `Check: ${f.checkId}${phrase === '' ? '' : ` · ${phrase}`}`;
}

describe('a finding that took in another check\'s finding names that check', () => {
  it('one static and one semantic finding of the same file and attack class: one finding, the semantic check named with the count 1', () => {
    const merged = mergeFindings([staticFinding()], [semanticFinding()]);

    expect(merged).toHaveLength(1);
    expect(merged[0].checkId).toBe('CRED-001');
    expect(merged[0].alsoReportedBy).toEqual([{ checkId: 'AST-CRED-001', count: 1 }]);
    // In JSON, as the field.
    expect(JSON.parse(JSON.stringify(merged[0])).alsoReportedBy).toEqual([{ checkId: 'AST-CRED-001', count: 1 }]);
    // On the text line.
    expect(checkLine(merged[0])).toBe('Check: CRED-001 · also reported by AST-CRED-001 (1 finding)');
  });

  it('two semantic checks taken into one static finding: both named, each with its count, ordered by check id', () => {
    const merged = mergeFindings(
      [staticFinding()],
      [
        // Given out of order, so the order of the record is shown to be by id.
        semanticFinding({ checkId: 'AST-CRED-003', severity: 'high' }),
        semanticFinding({ checkId: 'AST-CRED-001' }),
        semanticFinding({ checkId: 'AST-CRED-003', severity: 'low', line: 12 }),
      ],
    );

    expect(merged).toHaveLength(1);
    expect(merged[0].alsoReportedBy).toEqual([
      { checkId: 'AST-CRED-001', count: 1 },
      { checkId: 'AST-CRED-003', count: 2 },
    ]);
    expect(checkLine(merged[0])).toBe(
      'Check: CRED-001 · also reported by AST-CRED-001 (1 finding), AST-CRED-003 (2 findings)',
    );
  });

  it('each static finding that took the semantic finding in names it', () => {
    const merged = mergeFindings(
      [staticFinding(), staticFinding({ checkId: 'CRED-002', line: 7 })],
      [semanticFinding()],
    );

    expect(merged.map((f) => f.checkId)).toEqual(['CRED-001', 'CRED-002']);
    for (const f of merged) {
      expect(f.alsoReportedBy).toEqual([{ checkId: 'AST-CRED-001', count: 1 }]);
    }
  });

  it('a static record that is not applicable, or has no pass state, takes nothing in and names nothing', () => {
    const notApplicable = {
      checkId: 'CRED-001',
      name: 'Hardcoded Credential',
      description: 'Found hardcoded credential in source',
      category: 'Credential Security',
      message: 'Nothing was measured',
      fixable: false,
      file: 'config.json',
      attackClass: 'CRED-HARVEST',
      notApplicable: { subject: 'config.json', reason: 'the file is absent' },
    } as unknown as SecurityFindingDraft;
    const noPassState = { ...staticFinding({ checkId: 'CRED-002' }) } as Record<string, unknown>;
    delete noPassState.passed;
    const statics = [notApplicable, noPassState as unknown as SecurityFindingDraft];
    const before = JSON.stringify(statics);

    const merged = mergeFindings(statics, [semanticFinding()]);

    expect(merged).toHaveLength(2);
    for (const f of merged) {
      expect(Object.hasOwn(f, 'alsoReportedBy')).toBe(false);
      expect(checkLine(f)).toBe(`Check: ${f.checkId}`);
    }
    expect(JSON.stringify(merged)).toBe(before);

    // The same semantic finding beside a measured record of the same file
    // and attack class is taken in by that record alone.
    const mixed = mergeFindings([notApplicable, staticFinding({ checkId: 'CRED-003' })], [semanticFinding()]);
    expect(Object.hasOwn(mixed[0], 'alsoReportedBy')).toBe(false);
    expect(mixed[1].alsoReportedBy).toEqual([{ checkId: 'AST-CRED-001', count: 1 }]);
  });

  it('a finding that took nothing in is the finding it was, with no such field, beside one that took one in', () => {
    const untouched = staticFinding({ checkId: 'PERM-001', file: 'other.json', attackClass: 'PRIV-ESCALATION' });
    const alone = semanticFinding({ checkId: 'AST-EXFIL-001', file: 'skill.md', attackClass: 'SKILL-EXFIL' });
    const before = JSON.stringify(untouched);

    const merged = mergeFindings([staticFinding(), untouched], [semanticFinding(), alone]);

    expect(merged.map((f) => f.checkId)).toEqual(['CRED-001', 'PERM-001', 'AST-EXFIL-001']);
    // The static finding that matched nothing: every byte of it, in JSON and on the text line.
    expect(Object.hasOwn(merged[1], 'alsoReportedBy')).toBe(false);
    expect(JSON.stringify(merged[1])).toBe(before);
    expect(checkLine(merged[1])).toBe('Check: PERM-001');
    // The semantic finding that matched nothing is added as it was before.
    expect(Object.hasOwn(merged[2], 'alsoReportedBy')).toBe(false);
    expect(JSON.stringify(merged[2])).not.toContain('alsoReportedBy');
    expect(checkLine(merged[2])).toBe('Check: AST-EXFIL-001');
    // Non-vacuity: the same merge did record on the finding that took one in.
    expect(merged[0].alsoReportedBy).toEqual([{ checkId: 'AST-CRED-001', count: 1 }]);
  });

  it('the field is the only difference: the findings joined, their order and their severities are what they were', () => {
    const statics = [
      staticFinding({ severity: 'medium' }),
      staticFinding({ checkId: 'CRED-002', severity: 'critical', line: 3 }),
      staticFinding({ checkId: 'PERM-001', file: 'other.json', attackClass: 'PRIV-ESCALATION', severity: 'low' }),
    ];
    const merged = mergeFindings(statics, [
      semanticFinding({ severity: 'high' }),
      semanticFinding({ checkId: 'AST-EXFIL-001', file: 'skill.md', attackClass: 'SKILL-EXFIL', severity: 'high' }),
    ]);

    expect(merged.map((f) => `${f.checkId} ${f.severity} ${f.passed}`)).toEqual([
      'CRED-001 high false', // raised from medium by the semantic finding, as before
      'CRED-002 critical false', // never lowered
      'PERM-001 low false',
      'AST-EXFIL-001 high false',
    ]);
    // With the field taken off, the three static findings are the inputs with
    // the one raised severity and nothing else.
    const stripped = merged.slice(0, 3).map((f) => {
      const copy = { ...f } as Record<string, unknown>;
      delete copy.alsoReportedBy;
      return copy;
    });
    expect(stripped).toEqual([{ ...statics[0], severity: 'high' }, statics[1], statics[2]]);
    // The inputs themselves are not written to.
    expect(statics.every((f) => !Object.hasOwn(f, 'alsoReportedBy'))).toBe(true);
  });

  it('the field holds check ids and counts only, and no part of a value placed in the semantic finding\'s text', () => {
    // Built at run time from short pieces, so the file holds no such value.
    const planted = ['zq', 'PLANTED', String(6 * 7), 'w'.repeat(18), 'END'].join('');
    const semantic = semanticFinding({
      name: `Name ${planted}`,
      description: `Description ${planted}`,
      message: `Message ${planted}`,
      evidence: `Evidence ${planted}`,
      fix: `Fix ${planted}`,
      guidance: `Guidance ${planted}`,
      line: 41,
    });

    const merged = mergeFindings([staticFinding()], [semantic]);
    const field = merged[0].alsoReportedBy;

    expect(JSON.stringify(field)).toBe('[{"checkId":"AST-CRED-001","count":1}]');
    expect(field!.map((entry) => Object.keys(entry).sort())).toEqual([['checkId', 'count']]);
    // No run of the planted value, down to four characters, is in the field,
    // in the finding that carries it, or on its text line.
    const pieces = new Set<string>();
    for (let i = 0; i + 4 <= planted.length; i++) pieces.add(planted.slice(i, i + 4));
    const carried = [JSON.stringify(field), JSON.stringify(merged[0]), checkLine(merged[0])];
    for (const text of carried) {
      for (const piece of pieces) expect(text.includes(piece), `${piece} in ${text}`).toBe(false);
    }
    // The same holds after the finding has passed the report boundary.
    const emitted = emitFinding(merged[0]);
    expect(emitted.alsoReportedBy).toEqual([{ checkId: 'AST-CRED-001', count: 1 }]);
    expect(JSON.stringify(emitted)).not.toContain(planted);
  });
});

describe('the record and its words', () => {
  it('counts one more finding of a check without changing the list it was given', () => {
    const first = withAlsoReportedBy(undefined, 'AST-B-001');
    const second = withAlsoReportedBy(first, 'AST-A-001');
    const third = withAlsoReportedBy(second, 'AST-B-001');

    expect(first).toEqual([{ checkId: 'AST-B-001', count: 1 }]);
    expect(second).toEqual([{ checkId: 'AST-A-001', count: 1 }, { checkId: 'AST-B-001', count: 1 }]);
    expect(third).toEqual([{ checkId: 'AST-A-001', count: 1 }, { checkId: 'AST-B-001', count: 2 }]);
  });

  it('says nothing for a finding that took nothing in, and passes each check id through the channel\'s escape', () => {
    expect(alsoReportedByPhrase(undefined)).toBe('');
    expect(alsoReportedByPhrase([])).toBe('');
    expect(alsoReportedByPhrase([{ checkId: 'A<B', count: 3 }], (id) => id.replace('<', '&lt;')))
      .toBe('also reported by A&lt;B (3 findings)');
  });

  it('a benchmark control\'s failing record carries the field of the scan\'s own record, and none when the record has none', () => {
    const control = getControlsForLevel('L1').find((c) => c.checkIds.length > 0);
    expect(control).toBeDefined();
    const checkId = control!.checkIds[0];
    const failing = (extra: Partial<SecurityFindingDraft>) => emitFinding(staticFinding({ checkId, ...extra }));

    const withField = generateBenchmarkReport(
      [failing({ alsoReportedBy: [{ checkId: 'AST-CRED-001', count: 2 }] })],
      'L1',
    );
    const withoutField = generateBenchmarkReport([failing({})], 'L1');
    const recordsOf = (report: ReturnType<typeof generateBenchmarkReport>) =>
      report.categories.flatMap((cat) => cat.controls).find((c) => c.controlId === control!.id)!.failingRecords;

    expect(recordsOf(withField)).toEqual([
      { checkId, file: 'config.json', alsoReportedBy: [{ checkId: 'AST-CRED-001', count: 2 }] },
    ]);
    expect(recordsOf(withoutField)).toEqual([{ checkId, file: 'config.json' }]);
    expect(Object.hasOwn(recordsOf(withoutField)[0], 'alsoReportedBy')).toBe(false);
  });
});
