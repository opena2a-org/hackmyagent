// A pinned skill whose file changed is reported as SKILL-TAMPER, critical,
// whoever wrote it: this tool's own File Signing fix, or anyone else.

import { describe, it, expect } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { SkillGuardPlugin } from '../../../src/plugins/skillguard';
import { SignCryptPlugin } from '../../../src/plugins/signcrypt';
import { findingResolved } from '../../../src/plugins/core';
import type { Finding, Remediation } from '../../../src/plugins/core';
import { tempDir } from '../../helpers/temp-dir';

const SKILL = 'SKILL.md';
const BODY = '# Notes\nLists the notes in this folder.\n';

/** A directory with one skill, pinned by the Skill Safety Scanner fix. */
async function pinnedSkill(): Promise<{ dir: string; file: string; guard: SkillGuardPlugin }> {
  const dir = tempDir('pinned-skill-');
  const file = path.join(dir, SKILL);
  fs.writeFileSync(file, BODY, 'utf-8');

  const guard = new SkillGuardPlugin();
  await guard.init();
  const pinned = await guard.fix(dir);
  expect(pinned.map((r) => r.findingId)).toEqual(['SKILL-UNPIN']);
  // Pinned and unchanged: nothing to report until the file is written again.
  expect(await guard.scan(dir)).toEqual([]);
  return { dir, file, guard };
}

/**
 * The next Skill Safety Scanner scan and fix, as `fix-all` runs them, report
 * exactly one SKILL-TAMPER, and no remediation of the run marks it fixed.
 */
async function expectTamperOutstanding(
  dir: string,
  guard: SkillGuardPlugin,
  earlier: Remediation[] = [],
): Promise<void> {
  const tamper = (findings: Finding[]) => findings.filter((f) => f.id === 'SKILL-TAMPER');
  const reported = tamper(await guard.scan(dir));
  expect(reported).toMatchObject([
    { id: 'SKILL-TAMPER', severity: 'critical', filePath: SKILL, autoFixable: false },
  ]);

  const remediations = [...earlier, ...(await guard.fix(dir))];
  expect(findingResolved(reported[0], remediations)).toBe(false);
  // The fix leaves the pin as it was, so the scan after it reports the same.
  expect(tamper(await guard.scan(dir))).toEqual(reported);
}

describe('a pinned skill written after its pin is SKILL-TAMPER, critical', () => {
  it('when the File Signing fix writes into it', async () => {
    const { dir, file, guard } = await pinnedSkill();

    const signing = new SignCryptPlugin();
    await signing.init();
    const signed = await signing.fix(dir);
    expect(signed.find((r) => r.findingId === 'SKILL-001')?.filesModified).toContain(SKILL);
    const written = fs.readFileSync(file, 'utf-8');
    expect(written).not.toBe(BODY);
    expect(written.startsWith(BODY)).toBe(true);

    await expectTamperOutstanding(dir, guard, signed);
  });

  it('when one line is appended to its body by other hands', async () => {
    const { dir, file, guard } = await pinnedSkill();

    fs.appendFileSync(file, 'Also lists the notes in the parent folder.\n', 'utf-8');

    await expectTamperOutstanding(dir, guard);
  });
});
