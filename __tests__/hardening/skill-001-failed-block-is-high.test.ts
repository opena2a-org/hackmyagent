/**
 * SKILL-001 tells a signature block that is there and does not verify from a
 * skill that carries no block.
 *
 * Both were one medium finding. A block that is there and fails is a failed
 * authenticity check: it is a high finding, so `check` ends with 1. A skill
 * with no block stays medium, and so does a block that verifies under a key
 * the person running the scan has not chosen to trust; that finding names the
 * setting that holds the trusted keys.
 *
 * The verifier is the one SKILL-001 already used, `verifySigncryptSignature`.
 * Every fixture is signed for real by __tests__/helpers/signcrypt-signed.ts.
 * Importing that helper trusts its fixed signer through
 * `OPENA2A_TRUSTED_SIGNERS`; a key made here from another label stays
 * untrusted.
 */
import { describe, it, expect } from 'vitest';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import {
  blockFailsVerification,
  SIGNCRYPT_CLOSE,
  TRUSTED_SIGNERS_ENV,
  verifySigncryptSignature,
  type UnsignedReason,
} from '../../src/plugins/signcrypt-block';
import { signcryptSigned, testSigner } from '../helpers/signcrypt-signed';
import { tempDir } from '../helpers/temp-dir';

type Finding = { checkId: string; passed: boolean; severity: string; message: string; file?: string; fix?: string; guidance?: string };

const BODY = '---\nname: demo\ndescription: demo skill\n---\n# Demo\n\nSummarize a file.\n';
const SIGNED = signcryptSigned(BODY);
const TRUSTED = [testSigner().publicKey];
const OTHER_KEY = testSigner('skill-001-a-key-nobody-trusts');

/** One skill file for each reason the verifier gives for a block that is there and fails. */
const FAILED_BLOCKS: Array<[UnsignedReason, string]> = [
  ['hash-mismatch', SIGNED.replace('Summarize a file.', 'Summarize two files.')],
  ['unverified', SIGNED.replace(/^signer: .*$/m, `signer: ${OTHER_KEY.publicKey}`)],
  ['malformed-block', SIGNED.replace(/^(signed_at: .*)$/m, '$1\nnote: added')],
  ['incomplete-block', SIGNED.replace(SIGNCRYPT_CLOSE, '')],
  ['content-after-block', `${SIGNED}\nOne more line.\n`],
];

async function skill001(skill: string, relative = 'SKILL.md'): Promise<Finding> {
  const dir = tempDir('hma-skill-001-severity-');
  mkdirSync(path.dirname(path.join(dir, relative)), { recursive: true });
  writeFileSync(path.join(dir, relative), skill);
  const result = await new HardeningScanner().scan({ targetDir: dir, autoFix: false });
  const findings = (result.allFindings || result.findings) as Finding[];
  const found = findings.filter(f => f.checkId === 'SKILL-001');
  expect(found.map(f => f.file), 'one SKILL-001 finding for the one skill file').toEqual([relative]);
  return found[0];
}

describe('SKILL-001: a signature block that is there and does not verify is a high finding', () => {
  it.each(FAILED_BLOCKS)('%s: not passed, high', async (reason, skill) => {
    // The fixture is the case its label names, under the trusted key and under none.
    expect(verifySigncryptSignature(skill, TRUSTED)).toEqual({ signed: false, reason });
    expect(verifySigncryptSignature(skill, [])).toEqual({ signed: false, reason });

    const finding = await skill001(skill);
    expect(finding.passed).toBe(false);
    expect(finding.severity).toBe('high');
    expect(finding.message).toMatch(/^Skill is unsigned - /);
    // What to do about it is not "sign it": the file is not the one that was signed.
    expect(finding.fix).toMatch(/^Do not use /);
    expect(finding.guidance).toContain('does not verify');
  });

  it.each(FAILED_BLOCKS)('%s in a skill folder below the root: not passed, high', async (_reason, skill) => {
    const finding = await skill001(skill, 'skills/demo/SKILL.md');
    expect(finding.passed).toBe(false);
    expect(finding.severity).toBe('high');
  });

  it('an intact block under a trusted key passes', async () => {
    const finding = await skill001(SIGNED);
    expect(finding.passed).toBe(true);
    expect(finding.message).toBe(`Skill signature verified under signer key ${TRUSTED[0]}`);
  });

  it('no block: medium, with the message it had', async () => {
    const finding = await skill001(BODY);
    expect(finding.passed).toBe(false);
    expect(finding.severity).toBe('medium');
    expect(finding.message).toBe('Skill is unsigned - cannot verify authenticity or integrity');
  });

  it('an intact block under a key that is not trusted: medium, and the setting is named', async () => {
    const skill = signcryptSigned(BODY, OTHER_KEY);
    expect(verifySigncryptSignature(skill, TRUSTED)).toEqual({ signed: false, reason: 'untrusted-signer' });
    // Control: the block verifies, and only trust is missing.
    expect(verifySigncryptSignature(skill, [OTHER_KEY.publicKey]).signed).toBe(true);

    const finding = await skill001(skill);
    expect(finding.passed).toBe(false);
    expect(finding.severity).toBe('medium');
    expect(finding.message).toContain(TRUSTED_SIGNERS_ENV);
    expect(TRUSTED_SIGNERS_ENV).toBe('OPENA2A_TRUSTED_SIGNERS');
  });
});

describe('blockFailsVerification sorts the verifier\'s seven reasons', () => {
  const ALL: Record<UnsignedReason, boolean> = {
    'no-block': false,
    'untrusted-signer': false,
    'incomplete-block': true,
    'content-after-block': true,
    'malformed-block': true,
    'hash-mismatch': true,
    'unverified': true,
  };

  it.each(Object.entries(ALL) as Array<[UnsignedReason, boolean]>)('%s: %s', (reason, failed) => {
    expect(blockFailsVerification(reason)).toBe(failed);
  });
});
