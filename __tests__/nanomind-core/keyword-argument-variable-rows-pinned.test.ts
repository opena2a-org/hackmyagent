/**
 * What AST-CRED-001 and AST-CRED-003 report today on the `report.py` of #1239,
 * a Python call whose keyword arguments pass variables.
 *
 * Each row here is a finding the issue calls wrong: the text after the equals
 * sign is the name of a variable. The change that answers the issue updates
 * this file. The credentials that have to stay reported through that change are
 * held in `keyword-argument-credentials-pinned.test.ts`.
 */

import { describe, it, expect } from 'vitest';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';
import { tempDir } from '../helpers/temp-dir';

const DEF = 'def write_report(tokenizer_provenance, split_meta):';

const CASES: Array<{ name: string; lines: string[]; line: number }> = [
  {
    name: 'the four lines, one argument on each',
    lines: [DEF, '    return build(', '        tokenizer_provenance=tokenizer_provenance,', '        split_meta=split_meta,)'],
    line: 3,
  },
  {
    name: 'both arguments on one line',
    lines: [DEF, '    return build(', '        tokenizer_provenance=tokenizer_provenance, split_meta=split_meta,', '    )'],
    line: 3,
  },
  {
    name: 'a variable of another name',
    lines: [DEF, '    return build(', '        tokenizer_provenance=resolved_tokenizer_provenance,', '        split_meta=split_meta,)'],
    line: 3,
  },
  {
    name: 'the four lines below a comment that names session credentials',
    lines: [
      '# session credentials',
      DEF,
      '    return build(',
      '        tokenizer_provenance=tokenizer_provenance,',
      '        split_meta=split_meta,)',
    ],
    line: 4,
  },
];

describe('#1239 report.py: arguments that pass a variable, as reported today', () => {
  for (const { name, lines, line } of CASES) {
    it(`still reported: ${name}: AST-CRED-003 high`, async () => {
      const dir = tempDir('hma-report-py-');
      writeFileSync(join(dir, 'report.py'), `${lines.join('\n')}\n`, 'utf-8');
      const statics = await new HardeningScanner().scan({ targetDir: dir });
      const { mergedFindings } = await runNanoMindScan(dir, statics.findings, statics.projectType);
      const rows = mergedFindings
        .filter(f => !f.passed && ['AST-CRED-001', 'AST-CRED-003'].includes(f.checkId))
        .map(f => [f.checkId, f.severity, f.file, f.line]);
      expect(rows).toEqual([['AST-CRED-003', 'high', 'report.py', line]]);
    }, 120_000);
  }
});
