// The changelog, one design note and the test files below cite only what a
// reader of this repository can open: an issue or pull request number, a file
// in the tree, or a plain statement of the point. Each expression below is one
// shape of citation to a document that is not in the repository — a planning
// tag, a dated audit, a brief, a ledger, a review round — and every file listed
// must carry none of them (#1003).
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';

const REPO_ROOT = path.join(__dirname, '..', '..');

const FILES: readonly string[] = [
  'CHANGELOG.md',
  'docs/design/redteam-nanomind-judge.md',
  '__tests__/attack-engine/target-reader-redaction.test.ts',
  '__tests__/cli/hma07-claude-skills-cli-parity.test.ts',
  '__tests__/cli/redteam-training-export-gate.test.ts',
  '__tests__/cli/secure-unread-input-gate.test.ts',
  '__tests__/hardening/archive-extraction-fence.test.ts',
  '__tests__/hardening/finding-emit.test.ts',
  '__tests__/hardening/scanner.single-file-skill-target.test.ts',
  '__tests__/hardening/unread-input-ledger.test.ts',
  '__tests__/helpers/hma08-stub-registry.ts',
  '__tests__/nanomind-core/cred-harvest-prose-clause.test.ts',
  '__tests__/nanomind-core/semantic-family-coverage.test.ts',
  '__tests__/scanner/external-scanner-reachability.test.ts',
  '__tests__/scanner/permission-vocabulary.test.ts',
  '__tests__/semantic/cred-forwarding-inert-urls.test.ts',
  '__tests__/semantic/credential-context.test.ts',
  '__tests__/supply-chain/adm-zip-advisory-record.test.ts',
  '__tests__/supply-chain/adm-zip-call-sites.test.ts',
];

const SHAPES: ReadonlyArray<{ what: string; expression: RegExp; example: string }> = [
  { what: 'a planning tag', expression: /\bQGF-\d+/, example: 'QGF-101.AC2 holds' },
  { what: 'a registry unit tag', expression: /\bREG-\d+\b/, example: 'ships separately as REG-7' },
  { what: 'a review-round tag', expression: /\bR\d-\d+\b/, example: '// R3-1 — the fix survived' },
  { what: 'a dated audit', expression: /\baudit \d{4}-\d{2}-\d{2}\b/i, example: '(audit 2025-01-02)' },
  { what: 'a named audit', expression: /\b(?:new-user|advertised-command) audit\b/i, example: 'Origin: new-user audit' },
  { what: 'an audit lane', expression: /\blane [A-Z]\b|\bthis lane\b/, example: 'audit, lane C' },
  {
    what: 'a brief',
    expression: /\b(?:design|evidence|settlement|own|its) brief\b/i,
    example: "the issue's own brief named it",
  },
  { what: 'a ledger kept elsewhere', expression: /\bcouncil ledger\b/i, example: 'a trigger in the council ledger' },
  { what: 'a rule set kept elsewhere', expression: /\bbinding (?:org )?rules?\b/i, example: 'two binding org rules' },
  { what: 'a numbered plan item', expression: /\(PR \d+, \d+/, example: 'the fixes (PR 4, 5, C)' },
];

function hits(text: string): string[] {
  const found: string[] = [];
  text.split('\n').forEach((line, index) => {
    for (const shape of SHAPES) {
      if (shape.expression.test(line)) found.push(`${index + 1}: ${shape.what}: ${line.trim()}`);
    }
  });
  return found;
}

describe('citations name public issues, not documents outside the repository', () => {
  for (const shape of SHAPES) {
    it(`the expression for ${shape.what} matches its example`, () => {
      expect(hits(shape.example)).toHaveLength(1);
    });
  }

  it('the expressions leave issue numbers, criteria and coverage-ledger prose alone', () => {
    expect(
      hits(
        [
          "it('#773 AC1 the primary fixture', () => {});",
          '#438 CoverageLedger records inputs discovered but not read',
          'HMA-07.AC1 secure <dir> reports the same checkIds',
          'the follow-up unit (#772) can invert them',
        ].join('\n'),
      ),
    ).toEqual([]);
  });

  for (const rel of FILES) {
    it(`${rel} cites no document outside the repository`, () => {
      const text = fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8');
      expect(hits(text)).toEqual([]);
    });
  }
});
