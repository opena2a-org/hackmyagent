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

type Finding = { checkId: string; severity: string; passed: boolean; file?: string; message: string; details?: Record<string, unknown> };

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
});

/**
 * A PEM private key as text, generated at run time. `generateKeyPairSync` has
 * no seed to print; no assertion depends on which key it returns.
 */
function pemPrivateKey(): string {
  return generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
}

/** Writes `contents` under a new temp folder, plus a folder chain deeper than the key walk goes. */
async function boundedTree(contents: Record<string, string>): Promise<string> {
  const dir = tempDir('hma-cred002-bound-');
  for (const [rel, body] of Object.entries(contents)) {
    const full = path.join(dir, rel);
    await mkdir(path.dirname(full), { recursive: true });
    await writeFile(full, body);
  }
  let deep = dir;
  for (let i = 0; i < 30; i++) deep = path.join(deep, `d${i}`);
  await mkdir(deep, { recursive: true });
  return dir;
}

type Scan = Awaited<ReturnType<HardeningScanner['scan']>>;

/** The failed CRED-002 findings a scan kept that say the private-key scan was incomplete. */
function incompleteScanFindings(result: Scan): Finding[] {
  return (result.findings as Finding[]).filter(
    (f) => f.checkId === 'CRED-002' && !f.passed && f.message.startsWith('Private-key scan incomplete'),
  );
}

describe('CRED-002 on a walk that hit its bound, with a PEM key in a JSON field of an ignored file', () => {
  const IDENTITY_POSIX = '.opena2a/aim/identity.json';
  const cells: Array<[string, { hmaignore?: string; ignorePaths?: string[] }]> = [
    ['an .hmaignore entry for the file', { hmaignore: `${IDENTITY_POSIX}\n` }],
    ['an .hmaignore entry for its folder', { hmaignore: '.opena2a/\n' }],
    ['the ignore-path setting for the file', { ignorePaths: [IDENTITY_POSIX] }],
  ];

  for (const [name, { hmaignore, ignorePaths }] of cells) {
    it(`keeps the incomplete-scan HIGH on '.' in the findings and the score: ${name}`, async () => {
      const pem = pemPrivateKey();
      const withKey = await boundedTree({
        [IDENTITY_REL]: aimIdentity(pem),
        ...(hmaignore ? { '.hmaignore': hmaignore } : {}),
      });
      const result = await new HardeningScanner().scan({ targetDir: withKey, autoFix: false, ignorePaths });

      const incomplete = incompleteScanFindings(result);
      expect(incomplete).toHaveLength(1);
      expect(incomplete[0].severity).toBe('high');
      expect(incomplete[0].file).toBe('.');
      // Not set aside: neither out of scope nor suppressed carries a HIGH CRED-002.
      for (const row of [...(result.outOfScope ?? []), ...(result.suppressed ?? [])]) {
        expect(row.checkId === 'CRED-002' && row.severity === 'high', JSON.stringify(row)).toBe(false);
      }

      // The score carries it: the same tree with no key anywhere, under the
      // same ignore rule, reports the same finding and scores the same; the
      // same tree without the deep folders scores higher.
      const noKey = await boundedTree({
        [IDENTITY_REL]: aimIdentity('FAKE-PLACEHOLDER'),
        ...(hmaignore ? { '.hmaignore': hmaignore } : {}),
      });
      const noKeyResult = await new HardeningScanner().scan({ targetDir: noKey, autoFix: false, ignorePaths });
      expect(incompleteScanFindings(noKeyResult)).toHaveLength(1);
      expect(result.score).toBe(noKeyResult.score);

      const shallow = await scanShallow({
        [IDENTITY_REL]: aimIdentity('FAKE-PLACEHOLDER'),
        ...(hmaignore ? { '.hmaignore': hmaignore } : {}),
      }, ignorePaths);
      expect(incompleteScanFindings(shallow)).toHaveLength(0);
      expect(result.score).toBeLessThan(shallow.score);
    });
  }
});

async function scanShallow(contents: Record<string, string>, ignorePaths?: string[]): Promise<Scan> {
  const dir = tempDir('hma-cred002-shallow-');
  for (const [rel, body] of Object.entries(contents)) {
    const full = path.join(dir, rel);
    await mkdir(path.dirname(full), { recursive: true });
    await writeFile(full, body);
  }
  return new HardeningScanner().scan({ targetDir: dir, autoFix: false, ignorePaths });
}

/** The five dashes of a PEM armor line, so no line of this file is itself one. */
const DASHES = '-'.repeat(5);

/** One armored block with the label and body given, lines ended by `eol`. */
function pemBlock(label: string, body: string, eol = '\n'): string {
  return `${DASHES}BEGIN ${label}${DASHES}${eol}${body}${eol}${DASHES}END ${label}${DASHES}${eol}`;
}

/** A block with a private-key label and a body that is a note to the reader, not key material. */
const PLACEHOLDER_BLOCK = pemBlock('PRIVATE KEY', 'REPLACE_WITH_YOUR_KEY');

/** A PEM public key, generated at run time. */
function pemPublicKey(): string {
  return generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }).toString();
}

/** Real PEM private keys in the encodings node:crypto writes, each with its label. */
function pemPrivateKeysByLabel(): Array<[string, string]> {
  const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
  return [
    ['PRIVATE KEY (Ed25519, PKCS#8)', pemPrivateKey()],
    ['EC PRIVATE KEY (SEC1)', ec.export({ type: 'sec1', format: 'pem' }).toString()],
    ['RSA PRIVATE KEY (PKCS#1)', rsa.export({ type: 'pkcs1', format: 'pem' }).toString()],
    ['PRIVATE KEY (RSA, PKCS#8)', rsa.export({ type: 'pkcs8', format: 'pem' }).toString()],
    [
      'ENCRYPTED PRIVATE KEY',
      ec.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'FAKE-passphrase' }).toString(),
    ],
  ];
}

describe('a PEM private key in secretKey is reported, also when a placeholder block stands before it', () => {
  const fieldsOf = (value: string, field = 'secretKey'): string[] =>
    privateKeyFieldsInJson(JSON.stringify({ publicKey: 'FAKE-public', [field]: value }, null, 2));

  it('a real block alone, in every encoding and with every way of writing its line breaks', () => {
    for (const [label, pem] of pemPrivateKeysByLabel()) {
      expect(pem, label).toContain('PRIVATE KEY');
      expect(fieldsOf(pem), label).toEqual(['secretKey']);
      expect(fieldsOf(pem.replace(/\n/g, '\r\n')), `${label}, CRLF`).toEqual(['secretKey']);
      // Line breaks written as the two characters backslash and n, as a file
      // escaped twice holds them.
      expect(fieldsOf(pem.replace(/\n/g, '\\n')), `${label}, written \\n`).toEqual(['secretKey']);
      expect(fieldsOf(pem.replace(/\n/g, '')), `${label}, one line`).toEqual(['secretKey']);
      expect(fieldsOf(`  ${pem.trimEnd()}`), `${label}, no final line break`).toEqual(['secretKey']);
      expect(isPrivateKeyValue(pem), label).toBe(true);
    }
    for (const field of ['privateKey', 'private_key', 'PRIVATE-KEY', 'secret_key']) {
      expect(fieldsOf(pemPrivateKey(), field), field).toEqual([field]);
    }
  });

  it('a placeholder block, then a real one', () => {
    const real = pemPrivateKey();
    expect(fieldsOf(PLACEHOLDER_BLOCK + real)).toEqual(['secretKey']);
    expect(fieldsOf(PLACEHOLDER_BLOCK.repeat(3) + pemPublicKey() + real)).toEqual(['secretKey']);
    // A placeholder block that was never closed, then a real one.
    expect(fieldsOf(`${DASHES}BEGIN PRIVATE KEY${DASHES}\nTODO\n${real}`)).toEqual(['secretKey']);
    // Blocks written one after the other with nothing between them.
    expect(fieldsOf(PLACEHOLDER_BLOCK.replace(/\n/g, '') + real.replace(/\n/g, ''))).toEqual(['secretKey']);
  });

  it('a real block after text that opens a block and never closes it, or closes it with more dashes', () => {
    const real = pemPrivateKey();
    const oneLine = real.replace(/\n/g, '');
    const before = [
      // An opening marker in a sentence, then the key on the next line.
      `see ${DASHES}BEGIN and then\n`,
      `${DASHES}BEGIN PRIVATE KEY (below)\n`,
      `${DASHES}BEGIN PRIVATE KEY`,
      // A header closed by six to ten dashes, the last five of which open the key.
      ...[1, 2, 3, 4, 5].map((extra) => `${DASHES}BEGIN PRIVATE KEY${'-'.repeat(extra)}`),
      ...[1, 2, 3, 4, 5].map((extra) => `${DASHES}BEGIN PUBLIC KEY${'-'.repeat(extra)}`),
      // A block whose body stops short where the key starts.
      `${DASHES}BEGIN PRIVATE KEY${DASHES}AAAA`,
      `${DASHES}BEGIN PRIVATE KEY${DASHES}AAAA---`,
    ];
    for (const text of before) {
      expect(fieldsOf(text + real), JSON.stringify(text)).toEqual(['secretKey']);
      expect(fieldsOf(text + oneLine), `${JSON.stringify(text)}, one line`).toEqual(['secretKey']);
      expect(fieldsOf(text), `${JSON.stringify(text)} alone`).toEqual([]);
    }
  });

  it('a real block among pieces drawn in a fixed pseudo-random order, and the same pieces without it', () => {
    const real = pemPrivateKey();
    const pieces = [
      PLACEHOLDER_BLOCK,
      pemPublicKey(),
      pemBlock('CERTIFICATE', 'A'.repeat(64)),
      `${DASHES}BEGIN PRIVATE KEY`,
      `${DASHES}BEGIN PRIVATE KEY${DASHES}`,
      `${DASHES}BEGIN PRIVATE KEY${DASHES}TODO`,
      `${DASHES}BEGIN `,
      `${DASHES}END PRIVATE KEY${DASHES}`,
      DASHES,
      '--',
      '\n',
      '\\n',
      ' note ',
    ];
    // A fixed seed, named in every failure message, so a failure is replayed as it is.
    const SEED = 3501;
    let state = SEED;
    const next = (n: number): number => {
      state = (state * 1103515245 + 12345) & 0x7fffffff;
      return state % n;
    };
    for (let round = 0; round < 400; round++) {
      const drawn = Array.from({ length: 1 + next(8) }, () => pieces[next(pieces.length)]);
      const at = next(drawn.length + 1);
      const without = drawn.join('');
      const withKey = [...drawn.slice(0, at), real, ...drawn.slice(at)].join('');
      const where = `seed ${SEED}, round ${round}, key at piece ${at} of ${JSON.stringify(drawn)}`;
      expect(isPrivateKeyValue(withKey), where).toBe(true);
      expect(isPrivateKeyValue(without), where).toBe(false);
    }
  });

  it('a real block, then a placeholder one', () => {
    const real = pemPrivateKey();
    expect(fieldsOf(real + PLACEHOLDER_BLOCK)).toEqual(['secretKey']);
    expect(fieldsOf(real + pemPublicKey() + PLACEHOLDER_BLOCK.repeat(3))).toEqual(['secretKey']);
    expect(fieldsOf(PLACEHOLDER_BLOCK + real + PLACEHOLDER_BLOCK)).toEqual(['secretKey']);
  });

  it('a real block after many placeholder blocks, in a value near the size cap of the file', () => {
    const many = PLACEHOLDER_BLOCK.repeat(Math.floor((240 * 1024) / PLACEHOLDER_BLOCK.length));
    expect(many.length).toBeGreaterThan(200 * 1024);
    expect(fieldsOf(many + pemPrivateKey())).toEqual(['secretKey']);
    expect(fieldsOf(many)).toEqual([]);
    // Opening markers with no label end, and labels that run on, before a real block.
    const openings = `${DASHES}BEGIN `.repeat(20_000);
    expect(fieldsOf(openings + pemPrivateKey())).toEqual(['secretKey']);
    expect(fieldsOf(`${DASHES}BEGIN ${'X'.repeat(200_000)}`)).toEqual([]);
  });

  it('placeholder blocks only: no finding', () => {
    const values = [
      PLACEHOLDER_BLOCK,
      PLACEHOLDER_BLOCK.repeat(4),
      pemBlock('RSA PRIVATE KEY', '...'),
      pemBlock('PRIVATE KEY', ''),
      `${DASHES}BEGIN PRIVATE KEY${DASHES}`,
      // 39 base64 characters, one short of the floor; and the same 39 with
      // line breaks between them, real and written, which are not counted.
      pemBlock('PRIVATE KEY', 'A'.repeat(39)),
      pemBlock('PRIVATE KEY', 'A'.repeat(39).split('').join('\n')),
      pemBlock('PRIVATE KEY', 'A'.repeat(39).split('').join('\\n'), '\\n'),
      pemBlock('PRIVATE KEY', 'A'.repeat(39).split('').join('\\r\\n'), '\\r\\n'),
    ];
    for (const value of values) {
      expect(fieldsOf(value), JSON.stringify(value).slice(0, 80)).toEqual([]);
      expect(isPrivateKeyValue(value), JSON.stringify(value).slice(0, 80)).toBe(false);
    }
    // The floor itself: 40 base64 characters are a key body, however they are broken into lines.
    expect(fieldsOf(pemBlock('PRIVATE KEY', 'A'.repeat(40)))).toEqual(['secretKey']);
    expect(fieldsOf(pemBlock('PRIVATE KEY', 'A'.repeat(40).split('').join('\\n'), '\\n'))).toEqual(['secretKey']);
  });

  it('public keys and certificates only: no finding', () => {
    const publicKey = pemPublicKey();
    const body = publicKey.split('\n').filter((l) => l && !l.startsWith(DASHES)).join('\n');
    expect(body.length).toBeGreaterThanOrEqual(40);
    const values = [
      publicKey,
      publicKey + pemPublicKey(),
      pemBlock('CERTIFICATE', body),
      pemBlock('CERTIFICATE', body) + publicKey + PLACEHOLDER_BLOCK,
      generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'pkcs1', format: 'pem' }).toString(),
    ];
    for (const value of values) {
      expect(fieldsOf(value), value.slice(0, 40)).toEqual([]);
      expect(isPrivateKeyValue(value), value.slice(0, 40)).toBe(false);
    }
    // A private key under a field that is not a private-key field is not this check's.
    expect(privateKeyFieldsInJson(JSON.stringify({ publicKey: pemPrivateKey() }))).toEqual([]);
  });

  it('end to end: identity.json yields CRED-002 naming secretKey, on the line of the field', async () => {
    for (const before of ['', PLACEHOLDER_BLOCK]) {
      const text = aimIdentity(before + pemPrivateKey());
      const findings = await scanTree({ [IDENTITY_REL]: text });
      const cred002 = findings.filter((f) => f.checkId === 'CRED-002' && !f.passed);
      expect(cred002, 'one CRED-002 finding').toHaveLength(1);
      expect(cred002[0].severity).toBe('critical');
      expect(cred002[0].file).toBe(IDENTITY_REL);
      expect(cred002[0].message).toContain(`${IDENTITY_REL} (secretKey field)`);
      expect(cred002[0].details).toEqual({ files: [IDENTITY_REL], embeddedKeyFields: { [IDENTITY_REL]: ['secretKey'] } });
      const fieldLine = text.split('\n').findIndex((l) => l.trimStart().startsWith('"secretKey"')) + 1;
      expect(fieldLine).toBeGreaterThan(1);
      expect((cred002[0] as Finding & { line?: number }).line).toBe(fieldLine);
    }
  });

  it('end to end: identity.json whose secretKey holds only placeholder or public blocks stays clean', async () => {
    const findings = await scanTree({
      [IDENTITY_REL]: aimIdentity(PLACEHOLDER_BLOCK),
      'keys/pair.json': JSON.stringify({ privateKey: pemPublicKey() }),
    });
    expect(findings.find((f) => f.checkId === 'CRED-002' && !f.passed)).toBeUndefined();
    // No key counted, so the missing .gitignore stays a low advisory.
    expect(findings.find((f) => f.checkId === 'GIT-001' && !f.passed)?.severity).toBe('low');
  });

  it('on a walk that hit its bound, the key is reported beside the incomplete-scan finding, naming its file', async () => {
    const dir = await boundedTree({ [IDENTITY_REL]: aimIdentity(PLACEHOLDER_BLOCK + pemPrivateKey()) });
    const result = await new HardeningScanner().scan({ targetDir: dir, autoFix: false });
    const failed = (result.findings as Finding[]).filter((f) => f.checkId === 'CRED-002' && !f.passed);
    expect(failed.map((f) => [f.severity, f.file])).toEqual([['critical', IDENTITY_REL], ['high', '.']]);
    expect(failed[0].message).toContain(`${IDENTITY_REL} (secretKey field)`);
    expect(incompleteScanFindings(result)).toHaveLength(1);
    expect(result.outOfScope).toBeUndefined();
  });

  it('on a walk that hit its bound, an ignore entry for the file sets aside the key finding and nothing else', async () => {
    const identity = aimIdentity(PLACEHOLDER_BLOCK + pemPrivateKey());
    const dir = await boundedTree({ [IDENTITY_REL]: identity, '.hmaignore': '.opena2a/aim/identity.json\n' });
    const result = await new HardeningScanner().scan({ targetDir: dir, autoFix: false });

    // The incomplete-scan finding is the one CRED-002 finding left in scope.
    const failed = (result.findings as Finding[]).filter((f) => f.checkId === 'CRED-002' && !f.passed);
    expect(failed.map((f) => [f.severity, f.file])).toEqual([['high', '.']]);
    expect(incompleteScanFindings(result)).toHaveLength(1);

    // The key finding is recorded as out of scope, with the entry that set it aside.
    const rows = (result.outOfScope ?? []).filter((r) => r.checkId === 'CRED-002');
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ checkId: 'CRED-002', severity: 'critical', count: 1, suppressedBy: 'hmaignore-path' });
    const rule = result.hmaignore?.rules.find((r) => r.line === 1);
    expect(rule).toMatchObject({ rule: '.opena2a/aim/identity.json', channel: 'hmaignore-path' });
    expect(rule?.excluded).toContainEqual({ checkId: 'CRED-002', severity: 'critical', file: IDENTITY_REL });

    // The score before the verdict band caps it. It is the score of the same
    // tree with no key in it: the incomplete-scan finding is counted in both.
    const noKey = await boundedTree({ [IDENTITY_REL]: aimIdentity(PLACEHOLDER_BLOCK), '.hmaignore': '.opena2a/aim/identity.json\n' });
    const noKeyResult = await new HardeningScanner().scan({ targetDir: noKey, autoFix: false });
    expect(incompleteScanFindings(noKeyResult)).toHaveLength(1);
    expect(noKeyResult.outOfScope).toBeUndefined();
    expect(result.rawScore).toBe(noKeyResult.rawScore);
    // Without the entry, the same tree scores lower: the key finding counts too.
    const open = await boundedTree({ [IDENTITY_REL]: identity });
    const openResult = await new HardeningScanner().scan({ targetDir: open, autoFix: false });
    expect(openResult.rawScore).toBeLessThan(result.rawScore);
  });
});
