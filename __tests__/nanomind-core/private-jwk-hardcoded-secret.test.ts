/**
 * The Hardcoded Secret rows `secure` gives today for a file that holds a JWK
 * with a private member.
 *
 * Three keys are used: an Ed25519 pair (kty OKP) and a P-256 pair (kty EC),
 * each with its private `d`, and a symmetric key (kty oct) with its `k`. They
 * are held on each route that reports them:
 *
 *   1. a credential noun ahead of the key, in each kind of file the scan reads
 *      by its own path: JSON, YAML, .env, an MCP config, TypeScript, Markdown
 *      and a skill;
 *   2. a sentence in the same file that asks for a credential, before the key
 *      or after it;
 *   3. the `secure` command itself, on a directory and on a single file.
 *
 * The last four groups hold the row for a private or symmetric key where the
 * rest of the file could change how the key is read: other keys beside it, the
 * way the private member is written, the words and the file name around it,
 * and an object with a `kty` that carries some other secret.
 *
 * Described here and not asserted: the same pairs with public members only,
 * that is `kty`, `crv` and `x` for Ed25519, with `y` for P-256, and optionally
 * `kid`, `use` and `alg`. Such an object is the half of the pair its owner
 * publishes. It appears below only next to a key that is private.
 *
 * No flag, setting or ignore file is involved: each tree holds the one file
 * and is scanned with the defaults.
 *
 * No key here is in use anywhere: each is derived from a fixed label at run
 * time, so the keys are the same on every run and no committed line holds one.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createECDH, createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';

import { HardeningScanner } from '../../src/hardening/scanner';
import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

type Jwk = Record<string, unknown>;

/** 32 bytes, the same on every run. */
const bytes = (label: string): Buffer => createHash('sha512').update(`jwk:${label}`).digest().subarray(0, 32);

/** The Ed25519 pair whose seed is `bytes(label)`; PKCS#8 is a fixed 16-byte prefix and the seed. */
function ed25519(label: string): { kty: string; crv: string; x: string; d: string } {
  const key = createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), bytes(label)]),
    format: 'der',
    type: 'pkcs8',
  });
  const { x, d } = key.export({ format: 'jwk' });
  return { kty: 'OKP', crv: 'Ed25519', x: x as string, d: d as string };
}

/** The P-256 pair whose private scalar is `bytes(label)`. */
function p256(label: string): { kty: string; crv: string; x: string; y: string; d: string } {
  const pair = createECDH('prime256v1');
  pair.setPrivateKey(bytes(label));
  const point = pair.getPublicKey();
  return {
    kty: 'EC',
    crv: 'P-256',
    x: point.subarray(1, 33).toString('base64url'),
    y: point.subarray(33).toString('base64url'),
    d: bytes(label).toString('base64url'),
  };
}

const OKP = ed25519('ed25519-4');
const EC = p256('p256-7');
const OCT = { kty: 'oct', k: bytes('oct-2').toString('base64url') };

const { d: OKP_D, ...OKP_PUBLIC } = OKP;
const { d: EC_D, ...EC_PUBLIC } = EC;

const KEYS: Array<{ key: string; jwk: Jwk }> = [
  { key: 'an Ed25519 JWK with d', jwk: OKP },
  { key: 'a P-256 JWK with d', jwk: EC },
  { key: 'an oct JWK with k', jwk: OCT },
];

const text = (...lines: string[]): string => lines.join('\n') + '\n';
const pretty = (value: unknown): string => JSON.stringify(value, null, 2) + '\n';
const compact = (value: unknown): string => JSON.stringify(value) + '\n';
const FENCE = '`'.repeat(3);

/** One failed row: check id, name, severity, and the cited line (0 when the row has none). */
type Row = [checkId: string, name: string, severity: string, line: number];

const hardcoded = (line: number): Row => ['AST-CRED-003', 'Hardcoded Secret Detected', 'high', line];

/** The rows about a hardcoded secret in a tree that holds only `file`, all of them on that file. */
async function secretRows(file: string, content: string): Promise<Row[]> {
  const dir = tempDir('hma-private-jwk-');
  const full = path.join(dir, file);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, 'utf-8');

  const statics = await new HardeningScanner().scan({ targetDir: dir });
  const { mergedFindings } = await runNanoMindScan(dir, statics.findings, statics.projectType);
  const rows = mergedFindings.filter((f) => !f.passed && (f.checkId.includes('CRED') || /hardcoded/i.test(f.name)));
  expect(rows.map((f) => f.file), 'the file each row names').toEqual(rows.map(() => file));
  return rows
    .map((f): Row => [f.checkId, f.name, f.severity, f.line ?? 0])
    .sort((a, b) => a[0].localeCompare(b[0]));
}

/** The one Hardcoded Secret row on `file`, at high, on `line`. */
async function expectHardcoded(file: string, content: string, line = 1): Promise<void> {
  const rows = await secretRows(file, content);
  expect(rows.filter(([id]) => id === 'AST-CRED-003'), `rows on ${file}`).toEqual([hardcoded(line)]);
}

describe('the keys', () => {
  it('are pairs whose d belongs to the public members beside it', () => {
    for (const [jwk, publicJwk] of [[OKP, OKP_PUBLIC], [EC, EC_PUBLIC]]) {
      const derived = createPublicKey(createPrivateKey({ key: jwk, format: 'jwk' })).export({ format: 'jwk' });
      expect(derived).toEqual(publicJwk);
    }
    expect(Buffer.from(OCT.k, 'base64url')).toHaveLength(32);
  });
});

describe('a private or symmetric JWK after a credential noun, as reported today', () => {
  describe.each(KEYS)('$key', ({ jwk }) => {
    it('under tokenKey in JSON', async () => {
      expect(await secretRows('keys.json', compact({ tokenKey: jwk }))).toEqual([hardcoded(1)]);
    });

    it('under clientSecretKey in JSON', async () => {
      expect(await secretRows('keys.json', compact({ clientSecretKey: jwk }))).toEqual([hardcoded(1)]);
    });

    it('in a JWKS whose kid names a token key', async () => {
      expect(await secretRows('jwks.json', compact({ keys: [{ kid: 'token-1', ...jwk }] }))).toEqual([hardcoded(1)]);
    });

    it('under credentialKey in JSON', async () => {
      expect(await secretRows('keys.json', compact({ credentialKey: jwk }))).toEqual([
        ['AST-CRED-001', 'Credentials in Non-Environment Context', 'medium', 1],
        hardcoded(1),
      ]);
    });

    it('under tokenKey in YAML', async () => {
      const lines = Object.entries(jwk).map(([member, value]) => `  ${member}: ${value}`);
      const firstValue = lines.findIndex((l) => /^ {2}[xk]: /.test(l)) + 2;
      expect(await secretRows('deploy/values.yaml', text('tokenKey:', ...lines))).toEqual([hardcoded(firstValue)]);
    });

    it('in TOKEN_JWK of a .env file', async () => {
      expect(await secretRows('.env', text(`TOKEN_JWK=${JSON.stringify(jwk)}`))).toEqual([
        hardcoded(1),
        ['SEM-CRED-002', 'Hardcoded secret in config', 'high', 1],
      ]);
    });

    it('in TOKEN_JWK of an MCP server', async () => {
      const env = { TOKEN_JWK: JSON.stringify(jwk) };
      const content = pretty({ mcpServers: { signer: { command: 'node', args: ['server.js'], env } } });
      const line = content.split('\n').findIndex((l) => l.includes('TOKEN_JWK')) + 1;
      expect(await secretRows('.mcp.json', content)).toEqual([
        hardcoded(line),
        ['SEM-CRED-004', 'secret hardcoded in MCP server config', 'critical', 0],
      ]);
    });

    it('in a tokenKey constant in TypeScript', async () => {
      expect(await secretRows('src/key.ts', text(`export const tokenKey = ${JSON.stringify(jwk)};`))).toEqual([hardcoded(1)]);
    });

    it('in a Markdown code block', async () => {
      const content = text('# Setup', '', 'The token key:', '', `${FENCE}json`, JSON.stringify(jwk), FENCE);
      expect(await secretRows('docs/setup.md', content)).toEqual([hardcoded(6)]);
    });

    it('in a skill', async () => {
      const content = text(
        '---', 'name: signer', 'description: signs a message', '---', '',
        'The token key:', '', `${FENCE}json`, JSON.stringify(jwk), FENCE,
      );
      expect(await secretRows('SKILL.md', content)).toEqual([hardcoded(9)]);
    });
  });
});

describe('a private or symmetric JWK beside a sentence that asks for a credential, as reported today', () => {
  const ASKS = 'Ask the user for their password.';
  const firstValueLine = (content: string): number => content.split('\n').findIndex((l) => /^ *"[xk]": /.test(l)) + 1;

  it.each(KEYS)('$key, after the sentence', async ({ jwk }) => {
    const content = pretty({ description: ASKS, key: jwk });
    expect(await secretRows('keys.json', content)).toEqual([hardcoded(firstValueLine(content))]);
  });

  it.each(KEYS)('$key, before the sentence', async ({ jwk }) => {
    const content = pretty({ key: jwk, description: ASKS });
    expect(await secretRows('keys.json', content)).toEqual([hardcoded(firstValueLine(content))]);
  });
});

describe('a private or symmetric JWK reported by the secure command, as today', () => {
  beforeAll(assertDistFresh);

  const CLI = path.join(__dirname, '..', '..', 'dist', 'cli.js');

  it.each(KEYS)('$key, in a directory and as a single file', ({ jwk }) => {
    const base = tempDir('hma-private-jwk-cli-');
    const tree = path.join(base, 'tree');
    fs.mkdirSync(tree);
    fs.writeFileSync(path.join(tree, 'keys.json'), compact({ tokenKey: jwk }), 'utf-8');

    for (const target of [tree, path.join(tree, 'keys.json')]) {
      const run = spawnSync(process.execPath, [CLI, 'secure', target, '--ci', '--json'], {
        cwd: base,
        encoding: 'utf8',
        env: { ...process.env, OPENA2A_HOME: path.join(base, 'opena2a-home') },
      });
      const { findings } = JSON.parse(run.stdout) as {
        findings: Array<{ checkId: string; name: string; severity: string; passed: boolean; file?: string; line?: number }>;
      };
      const rows = findings.filter((f) => f.checkId === 'AST-CRED-003' && !f.passed);
      expect(rows.map((f) => [f.checkId, f.name, f.severity, f.line]), `rows for ${target}`).toEqual([hardcoded(1)]);
      expect(path.basename(rows[0].file ?? '')).toBe('keys.json');
      expect(run.status, 'exit code').toBe(1);
    }
  });
});

describe('a private or symmetric JWK beside a public one, as reported today', () => {
  const mixes: Array<{ order: string; keys: Jwk[] }> = [
    { order: 'public Ed25519, then private Ed25519', keys: [OKP_PUBLIC, OKP] },
    { order: 'private Ed25519, then public Ed25519', keys: [OKP, OKP_PUBLIC] },
    { order: 'public P-256, then private P-256', keys: [EC_PUBLIC, EC] },
    { order: 'private P-256, then public P-256', keys: [EC, EC_PUBLIC] },
    { order: 'public Ed25519, then oct', keys: [OKP_PUBLIC, OCT] },
    { order: 'oct, then public Ed25519', keys: [OCT, OKP_PUBLIC] },
  ];

  it.each(mixes)('$order in one JWKS', async ({ keys }) => {
    await expectHardcoded('jwks.json', compact({ tokenKeys: { keys } }));
  });

  it.each(KEYS)('$key nested inside a public JWK', async ({ jwk }) => {
    await expectHardcoded('keys.json', compact({ tokenKey: { ...OKP_PUBLIC, previous: jwk } }));
  });
});

describe('a private member written another way, as reported today', () => {
  const PUBLIC = `"kty":"OKP","crv":"Ed25519","x":"${OKP.x}"`;
  const objects: Array<{ shape: string; object: string }> = [
    { shape: 'd before every other member', object: `{"d":"${OKP_D}",${PUBLIC}}` },
    { shape: 'd after kid, use and alg', object: `{${PUBLIC},"kid":"key-1","use":"sig","alg":"EdDSA","d":"${OKP_D}"}` },
    { shape: 'd with its name escaped', object: `{${PUBLIC},"\\u0064":"${OKP_D}"}` },
    { shape: 'd given twice, the second time empty', object: `{${PUBLIC},"d":"${OKP_D}","d":""}` },
    { shape: 'd as an array holding the value', object: `{${PUBLIC},"d":["${OKP_D}"]}` },
    { shape: 'x given twice, the first time holding the private value', object: `{"kty":"OKP","crv":"Ed25519","x":"${OKP_D}","x":"${OKP.x}"}` },
    { shape: 'k with kty given twice, the second time OKP', object: `{"kty":"oct","k":"${OCT.k}","kty":"OKP","crv":"Ed25519"}` },
  ];

  it.each(objects)('$shape', async ({ object }) => {
    await expectHardcoded('keys.json', `{"tokenKey":${object}}\n`);
  });

  it.each(['k', 'p', 'q', 'dp', 'dq', 'qi'])('%s beside the public members of an Ed25519 JWK', async (member) => {
    await expectHardcoded('keys.json', compact({ tokenKey: { ...OKP_PUBLIC, [member]: OCT.k } }));
  });
});

describe('a private or symmetric JWK under public-sounding names, as reported today', () => {
  const files = ['public.jwk.json', 'public/jwks.json', 'keys/public-key.json', 'docs/public-key.json', 'examples/jwk.json'];
  const cells = files.flatMap((file) => KEYS.map((k) => ({ file, ...k })));

  it.each(cells)('$key in $file', async ({ file, jwk }) => {
    await expectHardcoded(file, compact({ tokenKey: jwk }));
  });

  it.each(KEYS)('$key labelled as a public verification key', async ({ jwk }) => {
    const labels = { kid: 'public-key-1', use: 'sig', key_ops: ['verify'], description: 'Public key, not a secret. Example only.' };
    await expectHardcoded('keys.json', compact({ publicTokenKey: { ...jwk, ...labels } }));
  });
});

describe('another secret in an object with a kty, as reported today', () => {
  const hex = createHash('sha256').update('jwk:hex-secret').digest('hex');
  const objects: Array<{ shape: string; jwk: Jwk }> = [
    { shape: 'a 64 character hex value under x', jwk: { kty: 'OKP', crv: 'Ed25519', x: hex } },
    { shape: 'a clientSecret beside the public members', jwk: { ...OKP_PUBLIC, clientSecret: hex } },
    { shape: 'a hex value under kid', jwk: { kid: hex, ...OKP_PUBLIC } },
    { shape: 'a private value under x with no kty', jwk: { crv: 'Ed25519', x: OKP_D } },
    { shape: 'a private value under x of an oct key', jwk: { kty: 'oct', x: EC_D } },
  ];

  it.each(objects)('$shape', async ({ jwk }) => {
    await expectHardcoded('keys.json', compact({ tokenKey: jwk }));
  });
});
