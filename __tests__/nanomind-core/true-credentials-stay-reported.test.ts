/**
 * Credentials that have to stay reported when the credential checks change.
 *
 * `credential-findings-22-issues-pinned.test.ts` holds findings that open
 * issues call wrong. This file is the other half: for each context those
 * issues touch (hex values, digest and commit keys, lock files, example files,
 * comments, Markdown, workflows, public key objects, key headers, long names)
 * it holds a value that is a credential, and asserts that it is reported, at
 * no less than the severity it has today, on the value's own line.
 *
 * A change to what the checks report leaves this file as it is. A finding
 * beyond the ones listed does not fail a case.
 *
 * The last group holds a credential together with a harmless value above it.
 * There the line cited today can be the harmless one (#1329), so those cases
 * assert the finding and its severity, and not the line.
 *
 * No flag, setting or ignore file is involved. No value here is live: each is
 * derived from a label at run time and assembled from parts.
 */
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tempDir } from '../helpers/temp-dir';
import { HardeningScanner } from '../../src/hardening/scanner';
import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';

const hex = (n: number, label: string): string =>
  createHash('sha512').update(`pin:${label}`).digest('hex').slice(0, n);
const alnum = (n: number, label: string): string =>
  createHash('sha512').update(`pin:${label}`).digest('base64').replace(/[^A-Za-z0-9]/g, '').slice(0, n);
const segment = (o: object): string => Buffer.from(JSON.stringify(o)).toString('base64url');

const githubToken = (label: string): string => ['ghp', alnum(36, label)].join('_');
const anthropicKey = (label: string): string => ['sk', 'ant', 'api03', alnum(48, label)].join('-');
const jwt = [
  segment({ alg: 'EdDSA', typ: 'JWT', kid: 'live-key-1' }),
  segment({ iss: 'did:web:issuer.invalid', sub: 'agent-7', exp: 1790000000 }),
  alnum(80, 'signature'),
].join('.');

const DASHES = '-'.repeat(5);
const KEY_HEADER = `${DASHES}BEGIN RSA PRIVATE KEY${DASHES}`;
const KEY_BLOCK = [KEY_HEADER, alnum(64, 'body-1'), alnum(64, 'body-2'), `${DASHES}END RSA PRIVATE KEY${DASHES}`];
const FENCE = '`'.repeat(3);

const text = (...lines: string[]): string => lines.join('\n') + '\n';
const json = (value: unknown): string => JSON.stringify(value, null, 2) + '\n';

type Severity = 'critical' | 'high' | 'medium' | 'low';
const RANK: Record<Severity, number> = { low: 1, medium: 2, high: 3, critical: 4 };

interface Tree {
  name: string;
  file: string;
  content: string;
  /** Directory below the temporary one to scan, for a target such as `.github`. */
  target?: string;
}

interface Located extends Tree {
  /** The credential, or the first line of it; its line is the one cited. */
  value: string;
  /** The cited line, where the value's first line also stands earlier in the file. */
  line?: number;
  reported: Array<[checkId: string, floor: Severity]>;
}

async function findingsOn(t: Tree): Promise<Array<{ checkId: string; severity: Severity; line?: number }>> {
  const base = tempDir('hma-true-cred-');
  const dir = t.target ? path.join(base, t.target) : base;
  const full = path.join(dir, t.file);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, t.content, 'utf-8');

  const statics = await new HardeningScanner().scan({ targetDir: dir });
  const { mergedFindings } = await runNanoMindScan(dir, statics.findings, statics.projectType);
  return mergedFindings
    .filter(f => !f.passed && f.file === t.file)
    .map(f => ({ checkId: f.checkId, severity: f.severity as Severity, line: f.line }));
}

const HIGH: Located['reported'] = [['AST-CRED-003', 'high']];
const CRITICAL: Located['reported'] = [['AST-CRED-003', 'critical']];

/** A bare hex secret of `width` characters, wherever its key or its sentence names it as one. */
function hexSecrets(width: 40 | 64): Located[] {
  const v = hex(width, `secret-${width}`);
  const at = (name: string, file: string, content: string, target?: string): Located => ({
    name: `a ${width} character hex value ${name}`,
    file,
    content,
    target,
    value: v,
    reported: HIGH,
  });
  return [
    at('under clientSecret in TypeScript', 'src/client.ts', text('export const settings = {', `  clientSecret: '${v}',`, '};')),
    at('under API_SECRET in Python', 'app/settings.py', text('import os', '', `API_SECRET = "${v}"`)),
    at('under clientSecret in JSON', 'service.json', json({ name: 'billing', clientSecret: v })),
    at('under client_secret in YAML', 'deploy/values.yaml', text('name: billing', `client_secret: ${v}`)),
    at('under api_token in TOML', 'service.toml', text('name = "billing"', `api_token = "${v}"`)),
    at('under API_SECRET in .env', '.env', text('APP_NAME=billing', `API_SECRET=${v}`)),
    at('under API_SECRET in .env.example', '.env.example', text('APP_NAME=billing', `API_SECRET=${v}`)),
    at('under API_SECRET on a commented line of .env.example', '.env.example', text('APP_NAME=billing', `# API_SECRET=${v}`)),
    at('under API_SECRET in a Markdown code block', 'docs/setup.md', text('# Setup', '', `${FENCE}sh`, `export API_SECRET=${v}`, FENCE)),
    at('in a Markdown table row named api secret', 'docs/runs.md', text('# Runs', '', '| Name | Value |', '| --- | --- |', `| api secret | ${v} |`)),
    at('under authToken in pnpm-lock.yaml', 'pnpm-lock.yaml', text("lockfileVersion: '9.0'", 'registry:', `  authToken: ${v}`)),
    at('under webhookSecretDigest, a digest-named secret', 'release.json', json({ version: '1.2', webhookSecretDigest: v })),
    at('under tokenSha256, a digest-named token', 'release.json', json({ version: '1.2', tokenSha256: v })),
    at('under commitToken, a commit-named token', 'release.json', json({ version: '1.2', commitToken: v })),
    at('under DEPLOY_TOKEN in a workflow', 'workflows/deploy.yml', text('jobs:', '  deploy:', '    env:', `      DEPLOY_TOKEN: ${v}`), '.github'),
    at('under secret in an object with a kty member', 'keys.json', json({ keys: [{ kty: 'OKP', crv: 'Ed25519', secret: v }] })),
    at('after the word password in a memory.context field', '.claude/settings.json', json({ memory: { context: `The deploy password is ${v}` } })),
  ];
}

const configValues: Located[] = ['password', 'token', 'secret', 'apiKey'].flatMap((key): Located[] => {
  const short = `Vq7${alnum(17, 'short')}`;
  const long = alnum(48, key);
  return [
    {
      name: `a 20 character value under ${key} in config.json`,
      file: 'config.json',
      content: json({ name: 'billing', [key]: short }),
      value: short,
      reported: [['SEM-CRED-002', 'high']],
    },
    {
      name: `a 48 character value under ${key} in config.json`,
      file: 'config.json',
      content: json({ name: 'billing', [key]: long }),
      value: long,
      reported: [['SEM-CRED-002', 'high'], ['AST-CRED-003', 'high']],
    },
  ];
});

const envPassword = `Vq7${alnum(17, 'env')}`;
const envSecret = alnum(44, 'session');

const LOCATED: Located[] = [
  // Vendor-shaped tokens, in source and in each position the issues touch.
  { name: 'a GitHub token in TypeScript', file: 'src/client.ts', content: text('export const client = connect({', `  githubToken: '${githubToken('ts')}',`, '});'), value: githubToken('ts'), reported: CRITICAL },
  { name: 'an Anthropic key in TypeScript', file: 'src/client.ts', content: text('export const client = connect({', `  apiKey: '${anthropicKey('ts')}',`, '});'), value: anthropicKey('ts'), reported: CRITICAL },
  { name: 'an Anthropic key on a commented line', file: 'src/client.ts', content: text('export const client = connect({});', `// apiKey: '${anthropicKey('comment')}'`), value: anthropicKey('comment'), reported: CRITICAL },
  { name: 'an Anthropic key below a long function name', file: 'src/client.ts', content: text('export function readTheStoredValueForTheNamedAccountAndRegion() {}', `export const apiKey = '${anthropicKey('name')}';`), value: anthropicKey('name'), reported: CRITICAL },
  { name: 'an Anthropic key on a route decorator', file: 'app/api.py', content: text(`@router.get("/validate/{token}", key="${anthropicKey('route')}")`, 'def validate(token):', '    return token'), value: anthropicKey('route'), reported: CRITICAL },
  { name: 'a GitHub token under archiveSha256', file: 'release.json', content: json({ version: '1.2', archiveSha256: githubToken('sha') }), value: githubToken('sha'), reported: CRITICAL },
  { name: 'an Anthropic key under commit', file: 'release.json', content: json({ version: '1.2', commit: anthropicKey('commit') }), value: anthropicKey('commit'), reported: CRITICAL },
  { name: 'a GitHub token under fixtureType', file: 'conformance.json', content: json({ fixtureType: githubToken('label') }), value: githubToken('label'), reported: CRITICAL },
  { name: 'an Anthropic key under x in an object with a kty member', file: 'keys.json', content: json({ keys: [{ kty: 'OKP', crv: 'Ed25519', x: anthropicKey('jwk') }] }), value: anthropicKey('jwk'), reported: CRITICAL },
  { name: 'a GitHub token under integrity in pnpm-lock.yaml', file: 'pnpm-lock.yaml', content: text("lockfileVersion: '9.0'", 'packages:', '  a@1.0.0:', `    resolution: {integrity: ${githubToken('lock')}}`), value: githubToken('lock'), reported: CRITICAL },
  { name: 'a GitHub token at a uses: pin of a workflow', target: '.github', file: 'workflows/deploy.yml', content: text('jobs:', '  deploy:', '    steps:', `      - uses: org/act@${githubToken('uses')}`), value: githubToken('uses'), reported: CRITICAL },
  { name: 'a GitHub token on a commented line of .env.example', file: '.env.example', content: text('APP_NAME=billing', `# GITHUB_TOKEN=${githubToken('example')}`), value: githubToken('example'), reported: CRITICAL },
  { name: 'an Anthropic key in a memory.context field', file: '.claude/settings.json', content: json({ memory: { context: `The api key is ${anthropicKey('memory')}` } }), value: anthropicKey('memory'), reported: [['CRED-001', 'critical'], ['AST-CRED-003', 'critical']] },

  // Real token shapes in a Markdown code block.
  { name: 'a GitHub token in a Markdown code block', file: 'docs/setup.md', content: text('# Setup', '', `${FENCE}sh`, `export GITHUB_TOKEN=${githubToken('md')}`, FENCE), value: githubToken('md'), reported: CRITICAL },
  { name: 'an Anthropic key in a Markdown code block', file: 'docs/setup.md', content: text('# Setup', '', `${FENCE}sh`, `curl -H "x-api-key: ${anthropicKey('md')}"`, FENCE), value: anthropicKey('md'), reported: CRITICAL },
  { name: 'a JWT assigned to SESSION_TOKEN in a Markdown code block', file: 'docs/setup.md', content: text('# Setup', '', `${FENCE}sh`, `export SESSION_TOKEN=${jwt}`, FENCE), value: jwt, reported: HIGH },

  // Private key blocks with a body, cited on the header.
  { name: 'a private key block in TypeScript', file: 'src/key.ts', content: text('export const key = `', ...KEY_BLOCK, '`;'), value: KEY_HEADER, reported: CRITICAL },
  { name: 'a private key block in a Go test', file: 'pkg/key_test.go', content: text('package key', '', 'var block = `', ...KEY_BLOCK, '`'), value: KEY_HEADER, reported: CRITICAL },
  { name: 'a private key block in YAML', file: 'deploy/key.yaml', content: text('name: tls', 'key: |', ...KEY_BLOCK.map(l => `  ${l}`)), value: KEY_HEADER, reported: CRITICAL },
  { name: 'a private key block in a Markdown code block', file: 'docs/setup.md', content: text('# Setup', '', FENCE, ...KEY_BLOCK, FENCE), value: KEY_HEADER, reported: CRITICAL },

  { name: 'a private key block below a key header with no body', file: 'src/key.ts', content: text(`export const header = '${KEY_HEADER}';`, 'export const key = `', ...KEY_BLOCK, '`;'), value: KEY_HEADER, line: 3, reported: CRITICAL },

  // Values in an .env file.
  { name: 'a DATABASE_PASSWORD in .env', file: '.env', content: text('APP_NAME=billing', `DATABASE_PASSWORD=${envPassword}`), value: envPassword, reported: [['SEM-CRED-002', 'high']] },
  { name: 'a SESSION_SECRET in .env', file: '.env', content: text('APP_NAME=billing', `SESSION_SECRET=${envSecret}`), value: envSecret, reported: [['SEM-CRED-002', 'high'], ['AST-CRED-003', 'high']] },
  { name: 'a GitHub token in .env', file: '.env', content: text('APP_NAME=billing', `GITHUB_TOKEN=${githubToken('env')}`), value: githubToken('env'), reported: [['CRED-001', 'critical'], ['SEM-CRED-002', 'high'], ['AST-CRED-003', 'critical']] },

  ...configValues,
  ...hexSecrets(40),
  ...hexSecrets(64),
];

const secret = hex(64, 'below');

/** A credential with a harmless value of the kind the issues name above it. */
const BELOW_ANOTHER_VALUE: Array<Tree & { floor: Severity }> = [
  { name: 'a hex clientSecret below a tapeSha256 digest', file: 'release.json', content: json({ tapeSha256: hex(64, 'tape'), clientSecret: secret }), floor: 'high' },
  { name: 'a hex clientSecret below a commit id', file: 'release.json', content: json({ commit: hex(40, 'commit'), clientSecret: secret }), floor: 'high' },
  { name: 'a hex API_SECRET below a long def name', file: 'app/settings.py', content: text('def read_the_stored_value_for_the_named_account_and_region():', '    return None', '', `API_SECRET = "${secret}"`), floor: 'high' },
  { name: 'a hex DEPLOY_TOKEN below an action pin', target: '.github', file: 'workflows/deploy.yml', content: text('jobs:', '  deploy:', '    steps:', `      - uses: actions/checkout@${hex(40, 'checkout')}`, '    env:', `      DEPLOY_TOKEN: ${secret}`), floor: 'high' },
  { name: 'a hex authToken below an integrity value', file: 'pnpm-lock.yaml', content: text('packages:', '  acorn@8.0.0:', `    resolution: {integrity: sha512-${alnum(80, 'acorn')}==}`, 'registry:', `  authToken: ${secret}`), floor: 'high' },
  { name: 'a hex clientSecret below a public JWK', file: 'keys.json', content: json({ keys: [{ kty: 'OKP', crv: 'Ed25519', x: alnum(43, 'x') }], clientSecret: secret }), floor: 'high' },
  { name: 'a hex API_SECRET below a placeholder line of .env.example', file: '.env.example', content: text('# SESSION_COOKIE_ENCRYPTION_KEY_PREVIOUS=your-old-base64-32-byte-key', `API_SECRET=${secret}`), floor: 'high' },
];

describe('credentials that stay reported, on their own line', () => {
  for (const c of LOCATED) {
    it(`stays reported: ${c.name}`, async () => {
      const lines = c.content.split('\n');
      const line = c.line ?? lines.findIndex(l => l.includes(c.value)) + 1;
      expect(lines[line - 1], 'the cited line holds the value').toContain(c.value);

      const found = await findingsOn(c);
      for (const [checkId, floor] of c.reported) {
        const here = found.filter(f => f.checkId === checkId && f.line === line);
        expect(here, `${checkId} at ${c.file}:${line}, got ${JSON.stringify(found)}`).not.toHaveLength(0);
        expect(Math.max(...here.map(f => RANK[f.severity])), `severity of ${checkId} at ${c.file}:${line}`)
          .toBeGreaterThanOrEqual(RANK[floor]);
      }
    });
  }
});

describe('credentials that stay reported below a harmless value', () => {
  for (const c of BELOW_ANOTHER_VALUE) {
    it(`stays reported: ${c.name}`, async () => {
      const found = (await findingsOn(c)).filter(f => f.checkId === 'AST-CRED-003');
      expect(found, `AST-CRED-003 on ${c.file}`).not.toHaveLength(0);
      expect(Math.max(...found.map(f => RANK[f.severity])), `severity on ${c.file}`).toBeGreaterThanOrEqual(RANK[c.floor]);
    });
  }
});
