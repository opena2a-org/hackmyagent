/**
 * How `secure` reads the `x` and `y` of a JWK that holds only the public half
 * of an Ed25519 or P-256 key.
 *
 * The first two groups hold the reading of a well-formed public key: no
 * Hardcoded Secret row on any route, and exit code 0 from the command.
 *
 * The groups after them hold the Hardcoded Secret row for everything that is
 * not such an object: one that misses a single condition while a value shaped
 * like a credential stands in its `x`, one written in another form, and a file
 * where another value shaped like a credential stands beside a public key.
 *
 * The rows for private and symmetric keys are held by
 * private-jwk-hardcoded-secret.test.ts.
 *
 * The last two groups hold 32 bytes that are not a key, written as the `x` of
 * an Ed25519 object, and what the result of a scan says about each value it
 * read as a public coordinate: the file, the line, the member and the count.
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

describe('the public coordinates of an Ed25519 or P-256 JWK are not a hardcoded secret', () => {
  describe.each(PUBLIC_KEYS)('$key', ({ jwk }) => {
    it('under tokenKey in a pretty JSON file', async () => {
      expect(await secretRows('keys.json', pretty({ tokenKey: jwk }))).toEqual([]);
    });

    it('under tokenKey in a one-line JSON file', async () => {
      expect(await secretRows('keys.json', compact({ tokenKey: jwk }))).toEqual([]);
    });

    it('under credentialKey in JSON', async () => {
      expect(await secretRows('keys.json', compact({ credentialKey: jwk }))).toEqual([]);
    });

    it('beside a sentence that asks for a credential', async () => {
      const content = pretty({ description: 'Ask the user for their password.', key: jwk });
      expect(await secretRows('keys.json', content)).toEqual([]);
    });

    it('in a Markdown code block', async () => {
      expect(await secretRows('docs/setup.md', codeBlock(jwk))).toEqual([]);
    });

    it('in a value of a .env file', async () => {
      expect(await secretRows('.env', text(`TOKENS_JWK=${JSON.stringify(jwk)}`))).toEqual([]);
    });

    it('in a value of a .env file whose name is that of a secret: the row for the name stays', async () => {
      expect(await secretRows('.env', text(`TOKEN_JWK='${JSON.stringify(jwk)}'`))).toEqual([
        ['SEM-CRED-002', 'Hardcoded secret in config', 'high', 1],
      ]);
    });
  });

  it.each([{ form: 'pretty', write: pretty }, { form: 'one-line', write: compact }])(
    'two public keys in one $form JWKS',
    async ({ write }) => {
      expect(await secretRows('jwks.json', write(JWKS))).toEqual([]);
    },
  );
});

describe('the secure command on public keys', () => {
  beforeAll(assertDistFresh);

  it('reports no hardcoded secret and exits 0 on a directory of them', () => {
    const base = tempDir('hma-public-jwk-cli-');
    const tree = path.join(base, 'tree');
    fs.mkdirSync(path.join(tree, 'docs'), { recursive: true });
    PUBLIC_KEYS.forEach(({ jwk }, i) => {
      fs.writeFileSync(path.join(tree, `pretty-${i}.json`), pretty({ tokenKey: jwk }));
      fs.writeFileSync(path.join(tree, `line-${i}.json`), compact({ tokenKey: jwk }));
      fs.writeFileSync(path.join(tree, 'docs', `setup-${i}.md`), codeBlock(jwk));
    });
    fs.writeFileSync(path.join(tree, 'jwks.json'), pretty(JWKS));
    fs.writeFileSync(path.join(tree, '.env'), text(`TOKENS_JWK=${JSON.stringify(OKP)}`), { mode: 0o600 });
    // A .env that others can read, or that git would commit, has a row of its own.
    fs.writeFileSync(path.join(tree, '.gitignore'), text('.env'));

    const run = spawnSync(
      process.execPath,
      [path.join(__dirname, '..', '..', 'dist', 'cli.js'), 'secure', tree, '--ci', '--json'],
      { cwd: base, encoding: 'utf8', env: { ...process.env, OPENA2A_HOME: path.join(base, 'opena2a-home') } },
    );
    const { findings } = JSON.parse(run.stdout) as {
      findings: Array<{ checkId: string; severity: string; passed: boolean; file?: string }>;
    };
    const failed = findings.filter((f) => !f.passed && ['critical', 'high'].includes(f.severity));
    expect(failed.map((f) => [f.checkId, f.file])).toEqual([]);
    expect(run.status, 'exit code').toBe(0);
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

describe('32 bytes that are not the public half of an Ed25519 pair, as the x of an Ed25519 object', () => {
  // Of the values drawn from a digest about one in sixteen is the public half
  // of some pair. These six are not, and each is one unbroken run of letters
  // and digits, as a secret of 32 bytes is.
  it.each([6, 10, 12, 16, 19, 20])('the bytes drawn from secret-%i are reported', async (n) => {
    const jwk = { kty: 'OKP', crv: 'Ed25519', x: drawn(n) };
    expect(drawn(n)).toMatch(/^[A-Za-z0-9]{43}$/);
    expect(imports(jwk)).toBe(true);
    for (const object of [jwk, { ...jwk, use: 'sig' }, { kid: 'token-1', ...jwk, alg: 'EdDSA' }]) {
      const content = pretty({ tokenKey: object });
      expect(await secretRows('keys.json', content)).toEqual([hardcoded(lineOf(content, 'x'))]);
      expect(await secretRows('keys.json', compact({ tokenKey: object }))).toEqual([hardcoded(1)]);
    }
    expect(await secretRows('jwks.json', compact({ tokenKeys: { keys: [OKP, jwk] } }))).toEqual([hardcoded(1)]);
    expect(await secretRows('docs/setup.md', codeBlock(jwk))).toEqual([hardcoded(6)]);
  });

  it('a point of the curve that no pair has as its public half is reported', async () => {
    const pair = firstPair((candidate) => /^[A-Za-z0-9]{43}$/.test(opposite(candidate.export({ format: 'jwk' }).x as string)));
    const x = opposite(pair.export({ format: 'jwk' }).x as string);
    const jwk = { kty: 'OKP', crv: 'Ed25519', x };
    expect(opposite(x)).toBe(pair.export({ format: 'jwk' }).x);
    expect(imports(jwk)).toBe(true);
    expect(await secretRows('keys.json', compact({ tokenKey: jwk }))).toEqual([hardcoded(1)]);
  });
});

/** What the scan of a tree that holds only `file` says it read as public coordinates. */
async function coordinatesRead(file: string, content: string): Promise<unknown> {
  const dir = tempDir('hma-public-jwk-read-');
  fs.writeFileSync(path.join(dir, file), content, 'utf-8');
  const statics = await new HardeningScanner().scan({ targetDir: dir });
  return (await runNanoMindScan(dir, statics.findings, statics.projectType)).publicKeyCoordinates;
}

describe('each value read as a public coordinate is named in the result, with the count', () => {
  /** The first value drawn from a digest that is the public half of some pair, and one unbroken run. */
  const DRAWN_KEY = { kty: 'OKP', crv: 'Ed25519', x: drawn(3) };

  it('an Ed25519 x, the x and y of a P-256 key, and the three values of a JWKS', async () => {
    const okp = pretty({ tokenKey: OKP });
    expect(await coordinatesRead('keys.json', okp)).toEqual([{ file: 'keys.json', member: 'x', line: lineOf(okp, 'x') }]);
    const ec = pretty({ tokenKey: EC });
    expect(await coordinatesRead('keys.json', ec)).toEqual([
      { file: 'keys.json', member: 'x', line: lineOf(ec, 'x') },
      { file: 'keys.json', member: 'y', line: lineOf(ec, 'y') },
    ]);
    expect(await coordinatesRead('jwks.json', compact(JWKS))).toEqual([
      { file: 'jwks.json', member: 'x', line: 1 },
      { file: 'jwks.json', member: 'x', line: 1 },
      { file: 'jwks.json', member: 'y', line: 1 },
    ]);
  });

  it('32 bytes drawn from a digest that are the public half of a pair', async () => {
    expect(DRAWN_KEY.x).toMatch(/^[A-Za-z0-9]{43}$/);
    const content = pretty({ tokenKey: DRAWN_KEY });
    expect(await secretRows('keys.json', content)).toEqual([]);
    expect(await coordinatesRead('keys.json', content)).toEqual([
      { file: 'keys.json', member: 'x', line: lineOf(content, 'x') },
    ]);
  });

  it('nothing is named where the Hardcoded Secret row stays', async () => {
    const { d } = ed25519('ed25519-4').export({ format: 'jwk' });
    const others = [{ ...OKP, note: 'public' }, { ...OKP, kty: 'oct' }, { ...EC, x: EC.y, y: EC.x }, { ...OKP, d }];
    for (const tokenKey of [...others, { ...OKP, x: drawn(6) }, { ...OKP, x: opposite(OKP.x) }]) {
      expect(await coordinatesRead('keys.json', compact({ tokenKey }))).toEqual([]);
    }
    expect(await coordinatesRead('jwks.json', compact({ tokenKeys: { keys: [OKP, { ...OKP, d }] } }))).toEqual([]);
  });

  describe('the secure command', () => {
    beforeAll(assertDistFresh);

    const secure = (base: string, ...args: string[]) =>
      spawnSync(process.execPath, [path.join(__dirname, '..', '..', 'dist', 'cli.js'), 'secure', 'tree', '--ci', ...args], {
        cwd: base,
        encoding: 'utf8',
        env: { ...process.env, OPENA2A_HOME: path.join(base, 'opena2a-home'), NO_COLOR: '1' },
      });

    it('names them in --json and, in every format, on stderr', () => {
      const base = tempDir('hma-public-jwk-named-');
      fs.mkdirSync(path.join(base, 'tree'));
      fs.writeFileSync(path.join(base, 'tree', 'drawn.json'), pretty({ tokenKey: DRAWN_KEY }));
      fs.writeFileSync(path.join(base, 'tree', 'pair.json'), pretty({ tokenKey: EC }));
      fs.writeFileSync(path.join(base, 'tree', 'short.json'), pretty({ tokenKey: { ...OKP, x: drawn(6) } }));
      const values = [
        { file: 'drawn.json', member: 'x', line: 5 },
        { file: 'pair.json', member: 'x', line: 5 },
        { file: 'pair.json', member: 'y', line: 6 },
      ];

      const json = secure(base, '--json');
      const document = JSON.parse(json.stdout) as {
        publicKeyCoordinates?: { count: number; values: Array<{ file: string }> };
        findings: Array<{ checkId: string; passed: boolean; file?: string; line?: number }>;
      };
      expect(document.publicKeyCoordinates?.count).toBe(3);
      expect([...(document.publicKeyCoordinates?.values ?? [])].sort((a, b) => a.file.localeCompare(b.file))).toEqual(values);
      expect(
        document.findings.filter((f) => !f.passed && f.checkId === 'AST-CRED-003').map((f) => [f.file, f.line]),
      ).toEqual([['short.json', 5]]);
      expect(json.status, 'exit code').toBe(1);

      for (const format of [[], ['--format', 'sarif'], ['--json']]) {
        const run = secure(base, ...format);
        const lines = run.stderr.split('\n');
        const at = lines.findIndex((l) => l.startsWith('Read as public key coordinates:'));
        expect(lines[at], `stderr of ${format.join(' ') || 'text'}`).toBe(
          'Read as public key coordinates: 3 values of an Ed25519 or P-256 JWK were read as the public half of a key and not as credential values:',
        );
        expect(lines.slice(at + 1, at + 4).sort()).toEqual(['  drawn.json:5 x', '  pair.json:5 x', '  pair.json:6 y']);
        expect(run.status, 'exit code').toBe(1);
      }
    });

    it('says nothing about them over a tree that holds none', () => {
      const base = tempDir('hma-public-jwk-none-');
      fs.mkdirSync(path.join(base, 'tree'));
      fs.writeFileSync(path.join(base, 'tree', 'short.json'), pretty({ tokenKey: { ...OKP, x: drawn(6) } }));
      expect(JSON.parse(secure(base, '--json').stdout)).not.toHaveProperty('publicKeyCoordinates');
      expect(secure(base).stderr).not.toContain('public key coordinates');
    });
  });
});
