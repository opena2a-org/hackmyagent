/**
 * The Hardcoded Secret rows `secure` gives today for a JWK that holds only the
 * public half of an Ed25519 or P-256 key, and for every object near to one.
 *
 * The first two groups hold the row for a well-formed public key on each
 * route that reports it: HIGH AST-CRED-003 on the line of its `x`, and exit
 * code 1 from the command.
 *
 * The groups after them hold the same row for an object that misses a single
 * condition of such a key while a value shaped like a credential stands in its
 * `x`, for one written in another form, and for a file where another value
 * shaped like a credential stands beside a public key.
 *
 * The rows for private and symmetric keys are held by
 * private-jwk-hardcoded-secret.test.ts.
 *
 * The last two groups hold 32 bytes that are not a key, written as the `x` of
 * an Ed25519 object and, with the `y` computed for them, as the `x` of a P-256
 * object. node:crypto imports each of these objects as a public key, and the
 * row is the row of a well-formed public key.
 *
 * No flag, setting or ignore file is involved: each tree is scanned with the
 * defaults. No key or secret here is in use anywhere: each is derived from a
 * fixed label at run time, so the values are the same on every run and no
 * committed line holds one.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createECDH, createHash, createPrivateKey, createPublicKey, type KeyObject } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';

import { HardeningScanner } from '../../src/hardening/scanner';
import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

type Jwk = Record<string, unknown>;

const digest = (label: string): Buffer => createHash('sha512').update(`jwk:${label}`).digest();

/** The Ed25519 pair whose seed is derived from `label`. */
const ed25519 = (label: string): KeyObject =>
  createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), digest(label).subarray(0, 32)]),
    format: 'der',
    type: 'pkcs8',
  });

/** The public half of that pair. */
const ed25519Public = (label: string): { kty: string; crv: string; x: string } => ({
  kty: 'OKP',
  crv: 'Ed25519',
  x: createPublicKey(ed25519(label)).export({ format: 'jwk' }).x as string,
});

/** The first pair of a fixed sequence of labels that `accept` takes. */
function firstPair(accept: (pair: KeyObject) => boolean): KeyObject {
  for (let n = 0; ; n++) {
    const pair = ed25519(`pair-${n}`);
    if (accept(pair)) return pair;
  }
}

/** The public half of the P-256 pair whose private scalar is derived from `label`. */
function p256Public(label: string): { kty: string; crv: string; x: string; y: string } {
  const pair = createECDH('prime256v1');
  pair.setPrivateKey(digest(label).subarray(0, 32));
  const point = pair.getPublicKey();
  return {
    kty: 'EC',
    crv: 'P-256',
    x: point.subarray(1, 33).toString('base64url'),
    y: point.subarray(33).toString('base64url'),
  };
}

/** `size` bytes in base64url with neither `-` nor `_`, the same on every run: one unbroken run of letters and digits. */
function unbroken(size: number): string {
  for (let n = 0; ; n++) {
    const value = digest(`${size}-bytes-${n}`).subarray(0, size).toString('base64url');
    if (/^[A-Za-z0-9]+$/.test(value)) return value;
  }
}

const OKP = ed25519Public('ed25519-4');
const EC = p256Public('p256-7');
const HEX = digest('hex-secret').subarray(0, 32).toString('hex');

const PUBLIC_KEYS: Array<{ key: string; jwk: Jwk }> = [
  { key: 'a public Ed25519 JWK', jwk: OKP },
  { key: 'a public P-256 JWK', jwk: EC },
  { key: 'a public Ed25519 JWK with use', jwk: { ...OKP, use: 'sig' } },
  {
    key: 'a public P-256 JWK with use, alg and a kid that names a token',
    jwk: { kty: 'EC', crv: 'P-256', use: 'sig', alg: 'ES256', kid: 'token-1', x: EC.x, y: EC.y },
  },
];

/** Two public keys in one set, the first with a kid that names a token. */
const JWKS = { keys: [{ kid: 'token-1', ...OKP }, { ...EC, kid: 'key-2', use: 'sig' }] };

const text = (...lines: string[]): string => lines.join('\n') + '\n';
const pretty = (value: unknown): string => JSON.stringify(value, null, 1) + '\n';
const compact = (value: unknown): string => JSON.stringify(value) + '\n';
const FENCE = '`'.repeat(3);

/** One failed row: check id, name, severity, and the cited line (0 when the row has none). */
type Row = [checkId: string, name: string, severity: string, line: number];

const hardcoded = (line: number): Row => ['AST-CRED-003', 'Hardcoded Secret Detected', 'high', line];

/** The rows about a credential in a tree that holds only `file`, all of them on that file. */
async function secretRows(file: string, content: string): Promise<Row[]> {
  const dir = tempDir('hma-public-jwk-');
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

/** The 1-based line of the first line of `content` that holds the member `name`. */
const lineOf = (content: string, name: string): number =>
  content.split('\n').findIndex((l) => l.trimStart().startsWith(`"${name}": `)) + 1;

const imports = (jwk: Jwk): boolean => {
  try {
    createPublicKey({ key: jwk as never, format: 'jwk' });
    return true;
  } catch {
    return false;
  }
};

const codeBlock = (jwk: Jwk): string => text('# Setup', '', 'The token key:', '', `${FENCE}json`, JSON.stringify(jwk), FENCE);

const inNonEnvironment: Row = ['AST-CRED-001', 'Credentials in Non-Environment Context', 'medium', 1];
const inConfig: Row = ['SEM-CRED-002', 'Hardcoded secret in config', 'high', 1];

describe('a JWK with only the public half of an Ed25519 or P-256 key, as reported today', () => {
  describe.each(PUBLIC_KEYS)('$key', ({ jwk }) => {
    it('under tokenKey in a pretty JSON file: the line of x', async () => {
      const content = pretty({ tokenKey: jwk });
      expect(await secretRows('keys.json', content)).toEqual([hardcoded(lineOf(content, 'x'))]);
    });

    it('under tokenKey in a one-line JSON file', async () => {
      expect(await secretRows('keys.json', compact({ tokenKey: jwk }))).toEqual([hardcoded(1)]);
    });

    it('under credentialKey in JSON', async () => {
      expect(await secretRows('keys.json', compact({ credentialKey: jwk }))).toEqual([inNonEnvironment, hardcoded(1)]);
    });

    it('beside a sentence that asks for a credential: the line of x', async () => {
      const content = pretty({ description: 'Ask the user for their password.', key: jwk });
      expect(await secretRows('keys.json', content)).toEqual([hardcoded(lineOf(content, 'x'))]);
    });

    it('in a Markdown code block', async () => {
      expect(await secretRows('docs/setup.md', codeBlock(jwk))).toEqual([hardcoded(6)]);
    });

    it('in a value of a .env file', async () => {
      expect(await secretRows('.env', text(`TOKENS_JWK=${JSON.stringify(jwk)}`))).toEqual([hardcoded(1)]);
    });

    it('in a value of a .env file whose name is that of a secret: with the row for the name', async () => {
      expect(await secretRows('.env', text(`TOKEN_JWK='${JSON.stringify(jwk)}'`))).toEqual([hardcoded(1), inConfig]);
    });
  });

  it('two public keys in one pretty JWKS: the line of the first x', async () => {
    const content = pretty(JWKS);
    expect(await secretRows('jwks.json', content)).toEqual([hardcoded(lineOf(content, 'x'))]);
  });

  it('two public keys in one one-line JWKS', async () => {
    expect(await secretRows('jwks.json', compact(JWKS))).toEqual([hardcoded(1)]);
  });
});

describe('the secure command on public keys, as today', () => {
  beforeAll(assertDistFresh);

  it('reports one hardcoded secret for each file of a directory of them and exits 1', () => {
    const base = tempDir('hma-public-jwk-cli-');
    const tree = path.join(base, 'tree');
    fs.mkdirSync(path.join(tree, 'docs'), { recursive: true });
    const expected: Array<[file: string, line: number]> = [];
    const write = (file: string, content: string, line: number, mode?: number): void => {
      fs.writeFileSync(path.join(tree, file), content, { mode });
      expected.push([file, line]);
    };
    PUBLIC_KEYS.forEach(({ jwk }, i) => {
      const content = pretty({ tokenKey: jwk });
      write(`pretty-${i}.json`, content, lineOf(content, 'x'));
      write(`line-${i}.json`, compact({ tokenKey: jwk }), 1);
      write(`docs/setup-${i}.md`, codeBlock(jwk), 6);
    });
    write('jwks.json', pretty(JWKS), lineOf(pretty(JWKS), 'x'));
    write('.env', text(`TOKENS_JWK=${JSON.stringify(OKP)}`), 1, 0o600);
    // A .env that others can read, or that git would commit, has a row of its own.
    fs.writeFileSync(path.join(tree, '.gitignore'), text('.env'));

    const run = spawnSync(
      process.execPath,
      [path.join(__dirname, '..', '..', 'dist', 'cli.js'), 'secure', tree, '--ci', '--json'],
      { cwd: base, encoding: 'utf8', env: { ...process.env, OPENA2A_HOME: path.join(base, 'opena2a-home') } },
    );
    const { findings } = JSON.parse(run.stdout) as {
      findings: Array<{ checkId: string; severity: string; passed: boolean; file?: string; line?: number }>;
    };
    const failed = findings.filter((f) => !f.passed && ['critical', 'high'].includes(f.severity));
    const byFile = <T extends unknown[]>(rows: T[]): T[] => rows.sort((a, b) => String(a[0]).localeCompare(String(b[0])));
    expect(byFile(failed.map((f) => [(f.file ?? '').split(path.sep).join('/'), f.checkId, f.severity, f.line]))).toEqual(
      byFile(expected.map(([file, line]) => [file, 'AST-CRED-003', 'high', line])),
    );
    expect(run.status, 'exit code').toBe(1);
  });
});

describe('an object that misses one condition of a public JWK is reported', () => {
  const V32 = unbroken(32);
  /** The same 32 bytes with the two unused bits of the last character set. */
  const lastCharOff = V32.slice(0, -1) + String.fromCharCode(V32.charCodeAt(V32.length - 1) + 1);
  const objects: Array<{ shape: string; jwk: Jwk }> = [
    ...['d', 'key_ops', 'ext', 'x5t', 'note', 'public'].map((name) => ({
      shape: `a member more, ${name}`,
      jwk: { ...OKP, [name]: 'sign' },
    })),
    { shape: 'a member more in an EC key', jwk: { ...EC, note: 'public' } },
    { shape: 'an Ed25519 x one byte short', jwk: { ...OKP, x: unbroken(31) } },
    { shape: 'an Ed25519 x one byte long', jwk: { ...OKP, x: unbroken(33) } },
    { shape: 'an Ed25519 x with padding', jwk: { ...OKP, x: `${V32}=` } },
    { shape: 'an Ed25519 x whose last character is not that of 32 bytes', jwk: { ...OKP, x: lastCharOff } },
    { shape: 'an Ed25519 x inside an array', jwk: { ...OKP, x: [V32] } },
    { shape: 'an Ed25519 key with a y', jwk: { ...OKP, y: EC.y } },
    { shape: 'an EC key without y', jwk: { kty: 'EC', crv: 'P-256', x: EC.x } },
    { shape: 'an EC x one byte short', jwk: { ...EC, x: unbroken(31) } },
    { shape: 'an EC y one byte long', jwk: { ...EC, y: unbroken(33) } },
    { shape: 'an EC pair that is not a point of the curve', jwk: { ...EC, x: V32 } },
    { shape: 'an EC pair with x and y exchanged', jwk: { ...EC, x: EC.y, y: EC.x } },
    { shape: 'kty oct', jwk: { ...OKP, kty: 'oct' } },
    { shape: 'kty in lower case', jwk: { ...OKP, kty: 'okp' } },
    { shape: 'no kty', jwk: { crv: 'Ed25519', x: OKP.x } },
    { shape: 'no crv', jwk: { kty: 'OKP', x: OKP.x } },
    { shape: 'crv X25519', jwk: { ...OKP, crv: 'X25519' } },
    { shape: 'crv Ed448', jwk: { ...OKP, crv: 'Ed448' } },
    { shape: 'crv secp256k1', jwk: { ...EC, crv: 'secp256k1' } },
    { shape: 'crv P-384', jwk: { ...EC, crv: 'P-384' } },
    { shape: 'crv Ed25519 in an EC key', jwk: { ...EC, crv: 'Ed25519' } },
  ];

  it.each(objects)('$shape', async ({ jwk }) => {
    expect(await secretRows('keys.json', compact({ tokenKey: jwk }))).toEqual([hardcoded(1)]);
  });

  it('the EC pairs above that are not points are refused by node:crypto', () => {
    expect(imports(EC)).toBe(true);
    expect(imports({ ...EC, x: V32 })).toBe(false);
    expect(imports({ ...EC, x: EC.y, y: EC.x })).toBe(false);
  });

  const members = `"kty":"OKP","crv":"Ed25519"`;
  const written: Array<{ shape: string; object: string }> = [
    { shape: 'x twice', object: `{${members},"x":"${V32}","x":"${OKP.x}"}` },
    { shape: 'x twice, the second name escaped', object: `{${members},"x":"${V32}","\\u0078":"${OKP.x}"}` },
    { shape: 'x twice, the first name escaped', object: `{${members},"\\u0078":"${V32}","x":"${OKP.x}"}` },
    { shape: 'kty twice', object: `{"kty":"oct",${members},"x":"${V32}"}` },
    { shape: 'kid twice', object: `{${members},"x":"${V32}","kid":"a","kid":"b"}` },
    { shape: 'a comma after the last member', object: `{${members},"x":"${V32}",}` },
    { shape: 'a comment between two members', object: `{${members},/* public */"x":"${V32}"}` },
    { shape: 'a bracket in place of the closing brace', object: `{${members},"x":"${V32}"]` },
  ];

  it.each(written)('$shape', async ({ object }) => {
    expect(await secretRows('keys.json', `{"tokenKey":${object}}\n`)).toEqual([hardcoded(1)]);
  });
});

describe('a public JWK in another written form is reported', () => {
  it.each(PUBLIC_KEYS.slice(0, 2))('$key as a YAML mapping', async ({ jwk }) => {
    const members = Object.entries(jwk).map(([name, value]) => `  ${name}: ${value}`);
    expect(await secretRows('deploy/values.yaml', text('tokenKey:', ...members))).toEqual([hardcoded(4)]);
  });

  it.each(PUBLIC_KEYS.slice(0, 2))('$key as an object literal with unquoted names', async ({ jwk }) => {
    const members = Object.entries(jwk).map(([name, value]) => `${name}: '${value}'`).join(', ');
    expect(await secretRows('src/key.ts', text(`export const tokenKey = { ${members} };`))).toEqual([hardcoded(1)]);
  });

  it('a public Ed25519 JWK as an escaped string inside JSON', async () => {
    expect(await secretRows('keys.json', compact({ tokenKeys: JSON.stringify(OKP) }))).toEqual([hardcoded(1)]);
  });
});

describe('another value beside the public coordinates is reported', () => {
  it.each(PUBLIC_KEYS.slice(0, 2))('$key with a hexadecimal kid, ahead of x and after it', async ({ jwk }) => {
    const ahead = pretty({ tokenKey: { kid: HEX, ...jwk } });
    expect(await secretRows('keys.json', ahead)).toEqual([hardcoded(lineOf(ahead, 'kid'))]);
    expect(await secretRows('keys.json', compact({ tokenKey: { kid: HEX, ...jwk } }))).toEqual([hardcoded(1)]);
    expect(await secretRows('keys.json', compact({ tokenKey: { ...jwk, kid: HEX } }))).toEqual([hardcoded(1)]);
  });

  it.each(['use', 'alg'])('a public Ed25519 JWK with a hexadecimal %s', async (name) => {
    expect(await secretRows('keys.json', compact({ tokenKey: { ...OKP, [name]: HEX } }))).toEqual([hardcoded(1)]);
  });

  it.each(PUBLIC_KEYS)('$key followed by a hexadecimal value under another name', async ({ jwk }) => {
    expect(await secretRows('keys.json', compact({ tokenKey: jwk, other: HEX }))).toEqual([hardcoded(1)]);
    expect(await secretRows('keys.json', compact({ tokenKeys: [jwk, { x: HEX }] }))).toEqual([hardcoded(1)]);
  });

  it('a value in the shape of a vendor key as the x of an Ed25519 JWK', async () => {
    const vendor = ['AK', 'IA'].join('') + HEX.toUpperCase().slice(0, 16);
    const x = Buffer.from(`${vendor}-${unbroken(32)}`.slice(0, 43), 'base64url').toString('base64url');
    expect(x.startsWith(`${vendor}-`)).toBe(true);
    expect(imports({ ...OKP, x })).toBe(true);
    const rows = await secretRows('keys.json', compact({ tokenKey: { ...OKP, x } }));
    expect(rows.filter(([id]) => id === 'AST-CRED-003')).toEqual([
      ['AST-CRED-003', 'Hardcoded Secret Detected', 'critical', 1],
    ]);
  });
});

describe('a private or symmetric key beside a public JWK is reported on the line it is today', () => {
  /** A `-` in the middle, so that the value is not one run of 40 letters and digits. */
  const split = (value: unknown): boolean => /^.{8,34}-.{8,34}$/.test(String(value));
  const { x, d } = firstPair((pair) => {
    const jwk = pair.export({ format: 'jwk' });
    return split(jwk.x) && split(jwk.d);
  }).export({ format: 'jwk' });
  const SPLIT = { kty: 'OKP', crv: 'Ed25519', x, d };
  const OCT = { kty: 'oct', k: digest('short-oct').subarray(0, 16).toString('base64url') };
  const others = [
    { other: 'an Ed25519 JWK whose x and d have a - in their middle', jwk: SPLIT },
    { other: 'an oct JWK of 16 bytes', jwk: OCT },
  ];

  it.each(others)('$other, in one JWKS with a public key', async ({ jwk }) => {
    for (const [i, keys] of [[OKP, jwk], [jwk, { kid: 'token-2', ...OKP }], [EC, jwk]].entries()) {
      const rows = await secretRows('jwks.json', compact({ tokenKeys: { keys } }));
      expect(rows, `set ${i}`).toEqual([hardcoded(1)]);
    }
    const content = pretty({ keys: [{ kid: 'token-1', ...OKP }, jwk] });
    expect(await secretRows('jwks.json', content)).toEqual([hardcoded(lineOf(content, 'x'))]);
  });

  it.each(others)('$other, written in another form', async ({ jwk }) => {
    const members = Object.entries(jwk);
    const literal = `{ ${members.map(([name, value]) => `${name}: '${value}'`).join(', ')} }`;
    const ts = text(`const tokenKey = ${JSON.stringify(OKP)};`, `const previous = ${literal};`);
    expect(await secretRows('src/key.ts', ts)).toEqual([hardcoded(1)]);

    const yaml = text(`tokenKey: ${JSON.stringify(OKP)}`, 'previous:', ...members.map(([name, value]) => `  ${name}: ${value}`));
    expect((await secretRows('deploy/values.yaml', yaml)).filter(([id]) => id === 'AST-CRED-003')).toEqual([hardcoded(1)]);

    const nested = compact({ tokenKey: OKP, previous: JSON.stringify(jwk) });
    expect(await secretRows('keys.json', nested)).toEqual([hardcoded(1)]);

    const name = 'd' in jwk ? '"d"' : '"k"';
    const escaped = compact({ tokenKey: OKP, previous: jwk }).replace(name, `"\\u00${name.charCodeAt(1).toString(16)}"`);
    expect(JSON.parse(escaped).previous).toEqual(jwk);
    expect(await secretRows('keys.json', escaped)).toEqual([hardcoded(1)]);
  });

  it('a PEM private key whose body is not one run of 40 letters and digits', async () => {
    const pem = firstPair((pair) => {
      const body = String(pair.export({ format: 'pem', type: 'pkcs8' })).split('\n')[1];
      return !/[A-Za-z0-9+=]{40}/.test(body);
    }).export({ format: 'pem', type: 'pkcs8' });
    const rows = await secretRows('keys.json', compact({ tokenKey: OKP, previous: pem }));
    expect(rows.filter(([id]) => id === 'AST-CRED-003')).toEqual([
      ['AST-CRED-003', 'Hardcoded Secret Detected', 'critical', 1],
    ]);
  });
});

/** The 32 bytes derived from `secret-n`, in base64url. */
const drawn = (n: number): string => digest(`secret-${n}`).subarray(0, 32).toString('base64url');

const mod = (a: bigint, m: bigint): bigint => ((a % m) + m) % m;

function power(base: bigint, exponent: bigint, m: bigint): bigint {
  let result = 1n;
  for (let b = mod(base, m), e = exponent; e > 0n; e >>= 1n, b = (b * b) % m) if (e & 1n) result = (result * b) % m;
  return result;
}

/** The prime of Ed25519, the constant of its curve, and the size of the group its public keys are points of. */
const Q = 2n ** 255n - 19n;
const D = mod(-121665n * power(121666n, Q - 2n, Q), Q);
const GROUP = 2n ** 252n + 27742317777372353535851937790883648493n;

const littleEndian = (bytes: Buffer): bigint => bytes.reduceRight((value, byte) => (value << 8n) | BigInt(byte), 0n);

/** The sum of two points of the Ed25519 curve. */
function sum([x1, y1]: [bigint, bigint], [x2, y2]: [bigint, bigint]): [bigint, bigint] {
  const t = mod(D * x1 * x2 * y1 * y2, Q);
  return [
    mod((x1 * y2 + y1 * x2) * power(1n + t, Q - 2n, Q), Q),
    mod((y1 * y2 + x1 * x2) * power(1n - t, Q - 2n, Q), Q),
  ];
}

/** Whether `x` encodes a point of the group the public half of every Ed25519 pair belongs to. */
function inGroupOfPublicKeys(x: string): boolean {
  const encoded = littleEndian(Buffer.from(x, 'base64url'));
  const y = encoded & ((1n << 255n) - 1n);
  if (y >= Q) return false;
  const square = mod((y * y - 1n) * power(D * y * y + 1n, Q - 2n, Q), Q);
  let root = power(square, (Q + 3n) / 8n, Q);
  if (mod(root * root - square, Q) !== 0n) root = mod(root * power(2n, (Q - 1n) / 4n, Q), Q);
  if (mod(root * root - square, Q) !== 0n) return false;
  if (root === 0n && encoded >> 255n === 1n) return false;
  if ((root & 1n) !== encoded >> 255n) root = Q - root;
  let total: [bigint, bigint] = [0n, 1n];
  for (let point: [bigint, bigint] = [root, y], k = GROUP; k > 0n; k >>= 1n, point = sum(point, point)) {
    if (k & 1n) total = sum(total, point);
  }
  return total[0] === 0n && total[1] === 1n;
}

/**
 * The encoding of the point opposite in both coordinates to the one `x`
 * encodes: 2^255 - 19 less its y, and the other sign. It is a point of the
 * curve, and no pair has it as its public half.
 */
function opposite(x: string): string {
  const bytes = Buffer.from(x, 'base64url');
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(bytes[i]);
  const sign = y >> 255n;
  let value = (2n ** 255n - 19n - (y & ((1n << 255n) - 1n))) | ((1n - sign) << 255n);
  const out = Buffer.alloc(32);
  for (let i = 0; i < 32; i++, value >>= 8n) out[i] = Number(value & 255n);
  return out.toString('base64url');
}

/** The rows of `jwk`, whose x is 32 drawn bytes, on each route a public key is reported on. */
async function expectReportedOnEachRoute(jwk: Jwk, alg: string): Promise<void> {
  expect(jwk.x).toMatch(/^[A-Za-z0-9]{43}$/);
  expect(imports(jwk)).toBe(true);
  for (const object of [jwk, { ...jwk, use: 'sig' }, { kid: 'token-1', ...jwk, alg }]) {
    const content = pretty({ tokenKey: object });
    expect(await secretRows('keys.json', content)).toEqual([hardcoded(lineOf(content, 'x'))]);
    expect(await secretRows('keys.json', compact({ tokenKey: object }))).toEqual([hardcoded(1)]);
  }
  expect(await secretRows('keys.json', compact({ credentialKey: jwk }))).toEqual([inNonEnvironment, hardcoded(1)]);
  const beside = pretty({ description: 'Ask the user for their password.', key: jwk });
  expect(await secretRows('keys.json', beside)).toEqual([hardcoded(lineOf(beside, 'x'))]);
  for (const first of [OKP, EC]) {
    expect(await secretRows('jwks.json', compact({ tokenKeys: { keys: [first, jwk] } }))).toEqual([hardcoded(1)]);
  }
  expect(await secretRows('docs/setup.md', codeBlock(jwk))).toEqual([hardcoded(6)]);
  expect(await secretRows('.env', text(`TOKENS_JWK=${JSON.stringify(jwk)}`))).toEqual([hardcoded(1)]);
  expect(await secretRows('.env', text(`TOKEN_JWK='${JSON.stringify(jwk)}'`))).toEqual([hardcoded(1), inConfig]);
}

describe('32 bytes that are not a key, as the x of an Ed25519 object, are reported', () => {
  it('the helper that tells the points public keys are drawn from', () => {
    expect(inGroupOfPublicKeys(OKP.x)).toBe(true);
    expect(inGroupOfPublicKeys(ed25519Public('ed25519-5').x)).toBe(true);
    expect(inGroupOfPublicKeys(opposite(OKP.x))).toBe(false);
  });

  // Of the values drawn from a digest about one in sixteen is a point of the
  // group public keys are drawn from. These six are not, and each is one
  // unbroken run of letters and digits, as a secret of 32 bytes is.
  it.each([6, 10, 12, 16, 19, 20])('the bytes drawn from secret-%i, which no pair has as its public half', async (n) => {
    expect(inGroupOfPublicKeys(drawn(n))).toBe(false);
    await expectReportedOnEachRoute({ kty: 'OKP', crv: 'Ed25519', x: drawn(n) }, 'EdDSA');
  });

  // This one is such a point: the object is in every part a public Ed25519 JWK.
  it('the bytes drawn from secret-3, which are a point of the group of public keys', async () => {
    expect(inGroupOfPublicKeys(drawn(3))).toBe(true);
    await expectReportedOnEachRoute({ kty: 'OKP', crv: 'Ed25519', x: drawn(3) }, 'EdDSA');
  });

  it('a point of the curve that no pair has as its public half', async () => {
    const pair = firstPair((candidate) => /^[A-Za-z0-9]{43}$/.test(opposite(candidate.export({ format: 'jwk' }).x as string)));
    const x = opposite(pair.export({ format: 'jwk' }).x as string);
    const jwk = { kty: 'OKP', crv: 'Ed25519', x };
    expect(opposite(x)).toBe(pair.export({ format: 'jwk' }).x);
    expect(inGroupOfPublicKeys(x)).toBe(false);
    expect(imports(jwk)).toBe(true);
    expect(await secretRows('keys.json', compact({ tokenKey: jwk }))).toEqual([hardcoded(1)]);
  });
});

/** The prime of P-256 and the constant of its curve. */
const P256 = 2n ** 256n - 2n ** 224n + 2n ** 192n + 2n ** 96n - 1n;
const B256 = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;

/** A y that makes a point of P-256 with `x`, where there is one: about half of all values of 32 bytes have one. */
function yFor(x: string): string | undefined {
  const value = BigInt(`0x${Buffer.from(x, 'base64url').toString('hex')}`);
  if (value >= P256) return undefined;
  const square = mod(value ** 3n - 3n * value + B256, P256);
  const y = power(square, (P256 + 1n) / 4n, P256);
  return (y * y) % P256 === square ? Buffer.from(y.toString(16).padStart(64, '0'), 'hex').toString('base64url') : undefined;
}

/** The 32 bytes derived from `p256-secret-n`, in base64url. */
const drawnForP256 = (n: number): string => digest(`p256-secret-${n}`).subarray(0, 32).toString('base64url');

describe('32 bytes that are not a key, as the x of a P-256 object beside the y computed for them, are reported', () => {
  it('the helper finds the y of a key, up to its sign, and none for the x of the pair exchanged', () => {
    const other = Buffer.from((P256 - BigInt(`0x${Buffer.from(EC.y, 'base64url').toString('hex')}`)).toString(16).padStart(64, '0'), 'hex');
    expect([EC.y, other.toString('base64url')]).toContain(yFor(EC.x));
    expect(imports({ ...EC, y: other.toString('base64url') })).toBe(true);
  });

  // Each of these four is one unbroken run of letters and digits, as a secret
  // of 32 bytes is, and has a y. The object is in every part a public P-256 JWK.
  it.each([0, 4, 7, 20])('the bytes drawn from p256-secret-%i', async (n) => {
    const x = drawnForP256(n);
    const y = yFor(x);
    expect(y).toBeDefined();
    await expectReportedOnEachRoute({ kty: 'EC', crv: 'P-256', x, y }, 'ES256');
  });
});
