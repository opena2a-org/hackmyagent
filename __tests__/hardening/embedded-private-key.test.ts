import { describe, it, expect } from 'vitest';
import { mkdir, writeFile } from 'node:fs/promises';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { isPrivateKeyValue, privateKeyFieldsInJson } from '../../src/hardening/embedded-private-key';
import { tempDir } from '../helpers/temp-dir';

/**
 * #577 — an Ed25519 private key written as a JSON VALUE was invisible to
 * `secure`. Measured before the fix: a tree holding only
 * `.opena2a/aim/identity.json` (the shape `fix-all --with-aim` used to write:
 * base64 `publicKey` plus base64 `secretKey`) scored 98/100 with zero credential
 * or key findings, while the same key as a `.key` file is CRED-002 CRITICAL.
 *
 * Every key below is generated at run time, so no committed line carries a
 * key-shaped literal.
 */

type Finding = { checkId: string; severity: string; passed: boolean; file?: string; line?: number; message: string; details?: Record<string, unknown> };

const IDENTITY_REL = path.join('.opena2a', 'aim', 'identity.json');

/** The serialisation aim-core writes: tweetnacl's 64-byte secretKey, base64. */
function aimIdentity(secretKey: string): string {
  return JSON.stringify({
    agentId: 'aim_FAKE',
    publicKey: randomBytes(32).toString('base64'),
    secretKey,
    agentName: 'FAKE-agent',
    createdAt: '2026-01-01T00:00:00.000Z',
  }, null, 2);
}

/** `pem` with its body replaced, so no armor line is written in this file. */
function withBody(pem: string, body: string): string {
  const lines = pem.trimEnd().split('\n');
  return [lines[0], body, lines[lines.length - 1], ''].join('\n');
}

async function scanTree(contents: Record<string, string>): Promise<Finding[]> {
  const dir = tempDir('hma577-');
  for (const [rel, body] of Object.entries(contents)) {
    const full = path.join(dir, rel);
    await mkdir(path.dirname(full), { recursive: true });
    await writeFile(full, body);
  }
  const result = await new HardeningScanner().scan({ targetDir: dir, autoFix: false });
  return result.findings as Finding[];
}

describe('#577 private key embedded as a JSON value', () => {
  describe('privateKeyFieldsInJson', () => {
    it('finds a key in every raw encoding a keypair library writes', () => {
      const cases: Array<[string, string]> = [
        ['secretKey', randomBytes(64).toString('base64')],
        ['secretKey', randomBytes(32).toString('base64')],
        ['privateKey', randomBytes(32).toString('base64url')],
        ['private_key', '0x' + randomBytes(32).toString('hex')],
        ['PRIVATE-KEY', randomBytes(64).toString('hex')],
      ];
      for (const [field, value] of cases) {
        expect(privateKeyFieldsInJson(JSON.stringify({ [field]: value })), `${field}=${value.length} chars`).toEqual([field]);
      }
    });

    it('finds a key nested in an object or array, once per field name', () => {
      const doc = { wallets: [{ privateKey: randomBytes(32).toString('base64') }, { privateKey: randomBytes(32).toString('base64') }] };
      expect(privateKeyFieldsInJson(JSON.stringify(doc))).toEqual(['privateKey']);
    });

    it('does not report a placeholder, a public key, a wrong length, or an unrelated field', () => {
      const docs = [
        { secretKey: 'FAKE-PLACEHOLDER' },
        { privateKey: '0x' + '0'.repeat(64) },
        { privateKey: '0123456789abcdef'.repeat(4) },
        { publicKey: randomBytes(32).toString('base64') },
        { secretKey: randomBytes(48).toString('base64') },
        { secretKey: randomBytes(31).toString('base64') },
        { token: randomBytes(32).toString('base64') },
        { secretKey: { nested: true } },
      ];
      for (const doc of docs) expect(privateKeyFieldsInJson(JSON.stringify(doc)), JSON.stringify(doc)).toEqual([]);
    });

    it('rejects a base64 value whose padding does not match its length', () => {
      const body = randomBytes(32).toString('base64').replace(/=+$/, '');
      expect(isPrivateKeyValue(body)).toBe(true);
      expect(isPrivateKeyValue(body + '=')).toBe(true);
      expect(isPrivateKeyValue(body + '==')).toBe(false);
    });

    it('returns nothing for text that is not JSON', () => {
      expect(privateKeyFieldsInJson(`{"secretKey": "${randomBytes(32).toString('base64')}"`)).toEqual([]);
    });
  });

  describe('secure', () => {
    it('reports the aim identity file as CRED-002 CRITICAL, naming the field', async () => {
      const findings = await scanTree({ [IDENTITY_REL]: aimIdentity(randomBytes(64).toString('base64')) });
      const cred002 = findings.find((f) => f.checkId === 'CRED-002' && !f.passed);
      expect(cred002, 'CRED-002 for the embedded secretKey').toBeDefined();
      expect(cred002!.severity).toBe('critical');
      expect(cred002!.file).toBe(IDENTITY_REL);
      expect(cred002!.message).toContain(`${IDENTITY_REL} (secretKey field)`);
      expect(cred002!.details).toEqual({ files: [IDENTITY_REL], embeddedKeyFields: { [IDENTITY_REL]: ['secretKey'] } });
      // The missing .gitignore is no longer a low advisory: a key is present.
      const git001 = findings.find((f) => f.checkId === 'GIT-001' && !f.passed);
      expect(git001?.severity).toBe('high');
    });

    it('catches a 32-byte key in a config file at any path', async () => {
      const findings = await scanTree({ 'deploy/signer.json': JSON.stringify({ privateKey: randomBytes(32).toString('hex') }) });
      const cred002 = findings.find((f) => f.checkId === 'CRED-002' && !f.passed);
      expect(cred002?.file).toBe(path.join('deploy', 'signer.json'));
    });

    it('stays clean for an identity whose secretKey is a placeholder, and for public material', async () => {
      const findings = await scanTree({
        [IDENTITY_REL]: aimIdentity('FAKE-PLACEHOLDER'),
        'keys/public.json': JSON.stringify({ publicKey: randomBytes(32).toString('base64') }),
      });
      expect(findings.find((f) => f.checkId === 'CRED-002' && !f.passed)).toBeUndefined();
      // No key counted, so the missing .gitignore stays a low advisory.
      expect(findings.find((f) => f.checkId === 'GIT-001' && !f.passed)?.severity).toBe('low');
    });
  });

  describe('a PEM private key in secretKey is reported, also when a placeholder block stands before it', () => {
    const ed = generateKeyPairSync('ed25519');
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const real = ed.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    const rsaPkcs1 = rsa.privateKey.export({ type: 'pkcs1', format: 'pem' }) as string;
    const publicKey = rsa.publicKey.export({ type: 'spki', format: 'pem' }) as string;
    const placeholder = withBody(real, '<your private key here>');
    const fieldsFor = (secretKey: string) => privateKeyFieldsInJson(JSON.stringify({ secretKey }));

    /** The value with real line breaks, and with each written as a backslash and a letter. */
    const spellings = (value: string): Array<[string, string]> => [
      ['real line breaks', value],
      ['CRLF line breaks', value.replace(/\n/g, '\r\n')],
      ['written \\n', value.replace(/\n/g, '\\n')],
      ['written \\r\\n', value.replace(/\n/g, '\\r\\n')],
    ];

    const reported: Array<[string, string]> = [
      ['a real block alone', real],
      ['a real PKCS#1 block alone', rsaPkcs1],
      ['a placeholder, then a real block', placeholder + real],
      ['a real block, then a placeholder', real + placeholder],
      ['a real block between two placeholders', placeholder + real + placeholder],
      ['a public key, then a real block', publicKey + real],
      ['a real block cut off before its END marker', rsaPkcs1.split('\n').slice(0, 4).join('\n')],
    ];
    for (const [name, value] of reported) {
      it(`${name} is reported`, () => {
        for (const [spelling, text] of spellings(value)) expect(fieldsFor(text), spelling).toEqual(['secretKey']);
      });
    }

    const notReported: Array<[string, string]> = [
      ['a placeholder only', placeholder],
      ['several placeholders', placeholder.repeat(5)],
      ['a public key only', publicKey],
      ['a placeholder, then a public key', placeholder + publicKey],
      ['a certificate only', publicKey.replace(/PUBLIC KEY/g, 'CERTIFICATE')],
    ];
    for (const [name, value] of notReported) {
      it(`${name} is not reported`, () => {
        for (const [spelling, text] of spellings(value)) expect(fieldsFor(text), spelling).toEqual([]);
      });
    }

    it('a body of 40 base64 characters is a key and 39 is not, line breaks not counted', () => {
      const body = (n: number) => randomBytes(30).toString('hex').slice(0, n).replace(/(.{8})/g, '$1\n');
      for (const [spelling, text] of spellings(withBody(real, body(40)))) expect(fieldsFor(text), spelling).toEqual(['secretKey']);
      for (const [spelling, text] of spellings(withBody(real, body(39)))) expect(fieldsFor(text), spelling).toEqual([]);
    });

    it('a real block under an unrelated field is not named', () => {
      expect(privateKeyFieldsInJson(JSON.stringify({ secretKey: placeholder, note: real }))).toEqual([]);
    });

    it('a value of the largest size read is judged in linear time', () => {
      const size = 256 * 1024;
      const begin = real.split('\n')[0];
      const fill = (unit: string) => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
      const hostile = [placeholder, begin, begin.slice(0, -5), begin.slice(0, 11), '-', begin + '\\'].map(fill);
      hostile.push(begin + fill('\\'), begin.slice(0, -5) + fill(' '));
      const start = performance.now();
      for (const value of hostile) expect(isPrivateKeyValue(value)).toBe(false);
      // Milliseconds when linear; a quadratic pass over one value takes many seconds.
      expect(performance.now() - start).toBeLessThan(5_000);
      expect(isPrivateKeyValue(fill(placeholder) + '\n' + real)).toBe(true);
    });

    it('identity.json yields CRED-002 naming secretKey and citing its line', async () => {
      for (const value of [real, placeholder + real, real + placeholder]) {
        const text = aimIdentity(value);
        const findings = await scanTree({ 'identity.json': text });
        const cred002 = findings.find((f) => f.checkId === 'CRED-002' && !f.passed);
        expect(cred002, 'CRED-002 for the PEM secretKey').toBeDefined();
        expect(cred002!.severity).toBe('critical');
        expect(cred002!.file).toBe('identity.json');
        expect(cred002!.line).toBe(text.split('\n').findIndex((l) => l.includes('"secretKey"')) + 1);
        expect(cred002!.message).toContain('identity.json (secretKey field)');
        expect(cred002!.details).toEqual({ files: ['identity.json'], embeddedKeyFields: { 'identity.json': ['secretKey'] } });
      }
    });

    it('identity.json with only a placeholder or a public key in secretKey yields no CRED-002', async () => {
      for (const value of [placeholder, publicKey]) {
        const findings = await scanTree({ 'identity.json': aimIdentity(value) });
        expect(findings.find((f) => f.checkId === 'CRED-002' && !f.passed)).toBeUndefined();
      }
    });
  });
});
