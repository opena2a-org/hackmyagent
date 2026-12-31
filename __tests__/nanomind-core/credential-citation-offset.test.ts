/**
 * Credential findings cite the offset the canonical scan recorded, not a line
 * found by searching the file again.
 *
 * AST-CRED-001 took its line from the first credential-shaped substring in the
 * file, so a 64-hex digest on the line above a key took the key's citation. And
 * the raw-bytes gate in front of AST-CRED-003 asked only the shared matcher,
 * whose character class has no `/`, so a name-gated AWS secret holding a `/`
 * was located by the scan and then dropped: no CRITICAL, no line, no Verify.
 *
 * The four cases below hold together. Every value is derived from a hash of a
 * fixed string, so the fixtures are the same on every run and no part of this
 * file is a credential; armor lines are assembled from parts.
 */

import { createHash } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { describe, it, expect } from 'vitest';

import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';
import { findCredentialFormatMatch, hasCredentialFormat } from '../../src/types/credential-format';
import { generateVerifyCommand } from '../../src/ui/verify-command';
import { tempDir } from '../helpers/temp-dir';

const sha = (seed: string, alg = 'sha256') => createHash(alg).update(seed).digest();

/** 64 lowercase hex characters: the shape of a SHA-256 digest. */
const DIGEST = sha('credential-citation-offset digest').toString('hex');

/** 40 base64 characters with a `/` in them, letters and digits elsewhere. */
const AWS_SECRET = (() => {
  const chars = sha('credential-citation-offset aws', 'sha512').toString('base64').replace(/[+/=]/g, 'Q');
  return `${chars.slice(0, 17)}/${chars.slice(18, 40)}`;
})();
const AWS_NAME = 'AWS_SECRET' + '_ACCESS_KEY';

const BEGIN = '-----B' + 'EGIN RSA PRIVATE KEY-----';
const END = '-----E' + 'ND RSA PRIVATE KEY-----';

/** A block shaped like a 2048-bit RSA key: 64-character base64 body lines. */
const PEM_BLOCK = (() => {
  const lines: string[] = [];
  for (let i = 0; i < 25; i++) {
    lines.push(sha(`credential-citation-offset pem ${i}`, 'sha512').toString('base64').replace(/[+/=]/g, 'k').slice(0, 64));
  }
  return [BEGIN, ...lines, END].join('\n');
})();

interface Cited {
  checkId: string;
  severity: string;
  line?: number;
  verify?: string;
}

async function credFindings(file: string, content: string): Promise<Cited[]> {
  const dir = tempDir('hma-cred-citation-');
  await writeFile(join(dir, file), content, 'utf-8');
  const result = await runNanoMindScan(dir, []);
  return result.mergedFindings
    .filter(f => !f.passed && f.checkId.startsWith('AST-CRED-'))
    .map(f => ({
      checkId: f.checkId,
      severity: f.severity,
      line: f.line,
      verify: generateVerifyCommand({ file: f.file, line: f.line, evidence: f.evidence }),
    }));
}

describe('fixture preconditions', () => {
  it('the digest is credential-shaped to the shared matcher, so it could take a citation', () => {
    expect(findCredentialFormatMatch(`pinned = "${DIGEST}"`)).toBeDefined();
  });

  it('the AWS secret holds a `/` and is not credential-shaped to the shared matcher', () => {
    expect(AWS_SECRET).toHaveLength(40);
    expect(AWS_SECRET).toContain('/');
    expect(hasCredentialFormat(`${AWS_NAME} = "${AWS_SECRET}"`)).toBe(false);
  });
});

describe('credential findings cite the offset the scan recorded', () => {
  it('a digest above a key does not take the citation', async () => {
    const content = [
      '// Release pins and the worker credential.',
      `const pinned = "${DIGEST}";`,
      '',
      `export const ${AWS_NAME} = "${AWS_SECRET}";`,
      '',
    ].join('\n');
    const cred = await credFindings('app.ts', content);
    expect(cred.map(f => f.checkId).sort()).toEqual(['AST-CRED-001', 'AST-CRED-003']);
    for (const f of cred) expect(f.line).toBe(4);
    expect(cred.find(f => f.checkId === 'AST-CRED-003')?.severity).toBe('critical');
  });

  it('a PEM header constant does not take the citation', async () => {
    const content = [
      '// Recognise private keys by their armor.',
      `export const PEM_HEADER = "${BEGIN}";`,
      'export function isPrivateKey(s: string): boolean { return s.startsWith(PEM_HEADER); }',
      '',
    ].join('\n');
    expect(await credFindings('pem.ts', content)).toEqual([]);
  });

  it('a PEM header constant beside a located key does not take the citation either', async () => {
    const content = [
      '// Recognise private keys by their armor.',
      `export const PEM_HEADER = "${BEGIN}";`,
      '',
      `export const ${AWS_NAME} = "${AWS_SECRET}";`,
      '',
    ].join('\n');
    const cred = await credFindings('pem-and-key.ts', content);
    expect(cred.map(f => f.checkId).sort()).toEqual(['AST-CRED-001', 'AST-CRED-003']);
    for (const f of cred) expect(f.line).toBe(4);
  });

  it('a real PEM block keeps a line and a Verify on its CRITICAL', async () => {
    const content = ['// Signing key.', `const key = \`${PEM_BLOCK}\`;`, 'export default key;', ''].join('\n');
    const cred = await credFindings('signer.ts', content);
    const critical = cred.filter(f => f.checkId === 'AST-CRED-003');
    expect(critical).toHaveLength(1);
    expect(critical[0].severity).toBe('critical');
    expect(critical[0].line).toBe(2);
    expect(critical[0].verify).toBe("sed -n '2p' 'signer.ts'");
  });

  it('an AWS secret holding a `/` keeps a line and a Verify on its CRITICAL', async () => {
    const content = ['import boto3', '', `${AWS_NAME} = "${AWS_SECRET}"`, ''].join('\n');
    const cred = await credFindings('worker.py', content);
    const critical = cred.filter(f => f.checkId === 'AST-CRED-003');
    expect(critical).toHaveLength(1);
    expect(critical[0].severity).toBe('critical');
    expect(critical[0].line).toBe(3);
    expect(critical[0].verify).toBe("sed -n '3p' 'worker.py'");
    expect(cred.find(f => f.checkId === 'AST-CRED-001')?.line).toBe(3);
  });
});
