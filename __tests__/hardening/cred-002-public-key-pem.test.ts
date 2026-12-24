/**
 * What CRED-002 reports today for a key file that holds a public key block
 * beside something else.
 *
 * A `.pem` and an SSH identity file are read by one content gate before
 * CRED-002 names them. These tests hold, before that gate is changed for
 * public key blocks, the finding each file below carries today: CRED-002,
 * failed, at critical, naming the file. They are written to stay as they are
 * when the gate changes.
 *
 * One test for each thing a file can hold next to a public key block:
 *
 *   1. a private key block, before it or after it, under each armor;
 *   2. a certificate and a private key block, in each order;
 *   3. a block under any other label, before it or after it;
 *   4. the words of a private key armor on a line outside any block;
 *   5. more bytes than the gate reads;
 *
 * and for a file that holds no PEM block at all: text, nothing, a block's
 * body without its armor, and the key in DER.
 *
 * No flag, setting or ignore file is involved: each tree holds the one file
 * and is scanned with the defaults.
 *
 * The key pair is an Ed25519 pair derived at run time from a seed this file
 * draws and prints, so no committed line carries a key. The armor lines are
 * assembled from their labels for the same reason. A block shown under an
 * armor other than the one node:crypto writes carries the same key bytes
 * under that label; the gate reads the armor, and the armor is what each test
 * is about.
 */
import { createPrivateKey, createPublicKey, randomBytes } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { describe, it, expect } from 'vitest';

import { HardeningScanner } from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';

type Finding = {
  checkId: string;
  severity: string;
  passed: boolean;
  file?: string;
  details?: Record<string, unknown>;
};

const seed = randomBytes(32);
console.log(`cred-002-public-key-pem: seed ${seed.toString('hex')}`);

// PKCS#8 for Ed25519 is a fixed 16-byte prefix followed by the 32-byte seed.
const privateKey = createPrivateKey({
  key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]),
  format: 'der',
  type: 'pkcs8',
});
const publicKey = createPublicKey(privateKey);

const PUBLIC_PEM = publicKey.export({ type: 'spki', format: 'pem' }) as string;
const PRIVATE_PEM = privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
const PUBLIC_DER = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;

const armor = (edge: 'BEGIN' | 'END', label: string): string => `${'-'.repeat(5)}${edge} ${label}${'-'.repeat(5)}`;

/** A PEM block under `label` holding `der`, in 64-column base64. */
function block(label: string, der: Buffer): string {
  const body = der.toString('base64').match(/.{1,64}/g) ?? [];
  return [armor('BEGIN', label), ...body, armor('END', label), ''].join('\n');
}

const publicBlock = (label: string): string => block(label, PUBLIC_DER);
const privateBlock = (label: string): string =>
  block(label, privateKey.export({ type: 'pkcs8', format: 'der' }) as Buffer);
/** Not a certificate: fixed bytes under the certificate armor. */
const certificateBlock = (): string => block('CERTIFICATE', Buffer.alloc(96, 0x5a));

/** The CRED-002 findings that failed, for a tree holding only `rel`. */
async function cred002For(rel: string, content: string | Buffer): Promise<Finding[]> {
  const dir = tempDir('hma-cred002-pem-');
  const full = path.join(dir, rel);
  await mkdir(path.dirname(full), { recursive: true });
  await writeFile(full, content);
  const result = await new HardeningScanner().scan({ targetDir: dir, autoFix: false });
  return (result.findings as Finding[]).filter((f) => f.checkId === 'CRED-002' && !f.passed);
}

async function expectReported(rel: string, content: string | Buffer): Promise<void> {
  const findings = await cred002For(rel, content);
  expect(findings, `CRED-002 on ${rel}`).toHaveLength(1);
  expect(findings[0].severity).toBe('critical');
  expect(findings[0].file).toBe(rel);
  expect(findings[0].details?.files).toEqual([rel]);
}

const PUBLIC_LABELS = ['PUBLIC KEY', 'RSA PUBLIC KEY'];
const PRIVATE_LABELS = ['PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY', 'OPENSSH PRIVATE KEY', 'ENCRYPTED PRIVATE KEY'];
const OTHER_LABELS = [
  'EC PUBLIC KEY',
  'PGP PUBLIC KEY BLOCK',
  'PUBLIC KEYS',
  'SSH2 PUBLIC KEY',
  'EC PARAMETERS',
  'DH PARAMETERS',
  'X509 CRL',
  'TRUSTED CERTIFICATE',
  'NEW CERTIFICATE REQUEST',
  'PKCS7',
  'public key',
  'private key',
];

describe('the fixtures', () => {
  it('carry the armor node:crypto writes for the pair, and the labels they are named for', () => {
    expect(PUBLIC_PEM.split('\n')[0]).toBe(armor('BEGIN', 'PUBLIC KEY'));
    expect(PRIVATE_PEM.split('\n')[0]).toBe(armor('BEGIN', 'PRIVATE KEY'));
    expect(publicBlock('PUBLIC KEY')).toBe(PUBLIC_PEM);
    expect(privateBlock('PRIVATE KEY')).toBe(PRIVATE_PEM);
    expect(publicBlock('RSA PUBLIC KEY').split('\n')[0]).toBe(armor('BEGIN', 'RSA PUBLIC KEY'));
    expect(certificateBlock().split('\n')[0]).toBe(armor('BEGIN', 'CERTIFICATE'));
  });
});

describe('CRED-002 on a .pem holding a public key block and a private key block, as reported today', () => {
  const pairs = PUBLIC_LABELS.flatMap((pub) => PRIVATE_LABELS.map((priv) => ({ pub, priv })));

  it.each(pairs)('a $pub block followed by a $priv block is reported at critical', async ({ pub, priv }) => {
    await expectReported('keys.pem', publicBlock(pub) + privateBlock(priv));
  });

  it.each(pairs)('a $priv block followed by a $pub block is reported at critical', async ({ pub, priv }) => {
    await expectReported('keys.pem', privateBlock(priv) + publicBlock(pub));
  });

  it.each(PUBLIC_LABELS)('a private key block between two %s blocks is reported at critical', async (pub) => {
    await expectReported('keys.pem', publicBlock(pub) + PRIVATE_PEM + publicBlock(pub));
  });

  it.each(PUBLIC_LABELS)('a private key block after two hundred %s blocks is reported at critical', async (pub) => {
    await expectReported('keys.pem', publicBlock(pub).repeat(200) + PRIVATE_PEM);
  });

  it('the pair written with CRLF line ends is reported at critical', async () => {
    await expectReported('keys.pem', (PUBLIC_PEM + PRIVATE_PEM).replace(/\n/g, '\r\n'));
  });

  it('the pair in a nested directory is reported at critical, naming the path', async () => {
    await expectReported(path.join('deploy', 'certs', 'keys.pem'), PUBLIC_PEM + PRIVATE_PEM);
  });
});

describe('CRED-002 on a .pem holding a certificate, a public key block and a private key block, as reported today', () => {
  const orders: Array<{ order: string; content: () => string }> = [
    { order: 'certificate, public key, private key', content: () => certificateBlock() + PUBLIC_PEM + PRIVATE_PEM },
    { order: 'certificate, private key, public key', content: () => certificateBlock() + PRIVATE_PEM + PUBLIC_PEM },
    { order: 'public key, certificate, private key', content: () => PUBLIC_PEM + certificateBlock() + PRIVATE_PEM },
    { order: 'public key, private key, certificate', content: () => PUBLIC_PEM + PRIVATE_PEM + certificateBlock() },
    { order: 'private key, certificate, public key', content: () => PRIVATE_PEM + certificateBlock() + PUBLIC_PEM },
    { order: 'private key, public key, certificate', content: () => PRIVATE_PEM + PUBLIC_PEM + certificateBlock() },
  ];

  it.each(orders)('in the order $order it is reported at critical', async ({ content }) => {
    await expectReported('bundle.pem', content());
  });
});

describe('CRED-002 on a .pem holding a public key block and a block under another label, as reported today', () => {
  const pairs = PUBLIC_LABELS.flatMap((pub) => OTHER_LABELS.map((other) => ({ pub, other })));

  it.each(pairs)('a $pub block followed by a "$other" block is reported at critical', async ({ pub, other }) => {
    await expectReported('mixed.pem', publicBlock(pub) + block(other, PUBLIC_DER));
  });

  it.each(pairs)('a "$other" block followed by a $pub block is reported at critical', async ({ pub, other }) => {
    await expectReported('mixed.pem', block(other, PUBLIC_DER) + publicBlock(pub));
  });
});

describe('CRED-002 on a .pem holding a public key block and other content, as reported today', () => {
  it.each(PUBLIC_LABELS)('a %s block under a line that names a private key is reported at critical', async (pub) => {
    await expectReported('noted.pem', `# the PRIVATE KEY for this pair is held in the vault\n${publicBlock(pub)}`);
  });

  it.each(PUBLIC_LABELS)('a %s block above a line that names a private key is reported at critical', async (pub) => {
    await expectReported('noted.pem', `${publicBlock(pub)}# the PRIVATE KEY for this pair is held in the vault\n`);
  });

  it.each(PUBLIC_LABELS)('a %s block in a file one byte over the 5 MiB the gate reads is reported at critical', async (pub) => {
    const head = Buffer.from(publicBlock(pub), 'utf-8');
    const cap = 5 * 1024 * 1024;
    await expectReported('large.pem', Buffer.concat([head, Buffer.alloc(cap + 1 - head.length, 0x0a)]));
  });

  it.each(PUBLIC_LABELS)('a %s block followed by a private key block past the 5 MiB the gate reads is reported at critical', async (pub) => {
    const head = Buffer.from(publicBlock(pub), 'utf-8');
    const cap = 5 * 1024 * 1024;
    await expectReported('large.pem', Buffer.concat([head, Buffer.alloc(cap, 0x0a), Buffer.from(PRIVATE_PEM, 'utf-8')]));
  });
});

describe('CRED-002 on a .pem holding no PEM block, as reported today', () => {
  const body = PUBLIC_DER.toString('base64');
  const cells: Array<{ shape: string; content: string | Buffer }> = [
    { shape: 'plain text', content: 'the signing key for the release pipeline\n' },
    { shape: 'nothing', content: '' },
    { shape: 'the base64 body of a public key with no armor', content: `${body}\n` },
    { shape: 'a public key in DER', content: PUBLIC_DER },
    { shape: 'the END line of a public key block and nothing before it', content: `${body}\n${armor('END', 'PUBLIC KEY')}\n` },
  ];

  it.each(cells)('a file holding $shape is reported at critical', async ({ content }) => {
    await expectReported('opaque.pem', content);
  });
});

describe('CRED-002 on an SSH identity holding a public key block and a private key block, as reported today', () => {
  const names = ['id_rsa', 'id_ed25519', 'id_ecdsa', 'id_dsa'];

  it.each(names)('.ssh/%s holding a public key block followed by a private key block is reported at critical', async (name) => {
    await expectReported(path.join('.ssh', name), PUBLIC_PEM + PRIVATE_PEM);
  });

  it.each(names)('.ssh/%s holding a private key block followed by a public key block is reported at critical', async (name) => {
    await expectReported(path.join('.ssh', name), PRIVATE_PEM + PUBLIC_PEM);
  });

  it.each(names)('.ssh/%s holding a public key block and a block under another label is reported at critical', async (name) => {
    await expectReported(path.join('.ssh', name), PUBLIC_PEM + block('EC PARAMETERS', PUBLIC_DER));
  });
});
