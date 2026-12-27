/**
 * The repository carries an inventory of every cryptographic use in its code:
 * cbom.cdx.json, a CycloneDX document with cryptographic properties, and
 * docs/cryptography-inventory.md, a page made from the same data.
 * scripts/generate-cbom.mjs writes both from the source and the lockfile.
 *
 * These tests hold the inventory to four things: the generator's `--check`
 * agrees with the committed files, so a crypto call that is added, removed or
 * moved without a regeneration fails here with the command to run; every entry
 * says where it is, what it protects and for how long, and how its algorithm
 * would be replaced; a call planted in a copy of the source, and a committed
 * row that points at no call, are reported by file and line; and text that
 * only names an algorithm, or a rule that looks for an API key or a token of
 * another party, is listed apart, not as a use.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { inventory } from '../../scripts/generate-cbom.mjs';
import { tempDir } from '../helpers/temp-dir';

const REPO_ROOT = path.resolve(__dirname, '..', '..');
const GENERATOR = path.join(REPO_ROOT, 'scripts', 'generate-cbom.mjs');
const CBOM_PATH = 'cbom.cdx.json';
const TABLE_PATH = 'docs/cryptography-inventory.md';
const RECORDS_PATH = 'scripts/crypto-uses.json';
const REGENERATE_COMMAND = 'node scripts/generate-cbom.mjs';
const CANNOT_REPLACE = 'Cannot be replaced without breaking old records: ';

interface Component {
  type: string;
  'bom-ref': string;
  name: string;
  version?: string;
  cryptoProperties?: { assetType: string; algorithmProperties?: { cryptoFunctions: string[] }; protocolProperties?: { type: string } };
  evidence?: { occurrences: Array<{ location: string; line: number; offset: number; symbol: string; additionalContext: string }> };
  properties: Array<{ name: string; value: string }>;
}

interface Cbom {
  bomFormat: string;
  specVersion: string;
  serialNumber?: string;
  metadata: { timestamp?: string; component: { name: string }; properties: Array<{ name: string; value: string }> };
  components: Component[];
}

interface Use {
  file: string;
  line: number;
  symbol: string;
  api: string;
  operation: string;
  algorithm: string;
  parameters: Record<string, unknown>;
  library: string;
  kind: string;
}

function run(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const result = spawnSync(process.execPath, [GENERATOR, ...args], { cwd: REPO_ROOT, encoding: 'utf-8', maxBuffer: 64 * 1024 * 1024 });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

const readCbom = (root: string): Cbom => JSON.parse(fs.readFileSync(path.join(root, CBOM_PATH), 'utf-8')) as Cbom;
const usesIn = (cbom: Cbom): Component[] => cbom.components.filter((c) => c.type === 'cryptographic-asset');
const at = (component: Component) => component.evidence!.occurrences[0];
const property = (component: Component, name: string): string | undefined =>
  component.properties.find((p) => p.name === `hackmyagent:${name}`)?.value;

const SOURCE_FILE = /\.([cm]?[jt]s|json|sh|ya?ml|md)$|(^|\/)Dockerfile[^/]*$/;

/** A copy of what the generator reads and writes. Installed and built directories are left out. */
function copyOfRepository(): string {
  const root = tempDir('hma-cbom-');
  const copy = (name: string): void =>
    fs.cpSync(path.join(REPO_ROOT, name), path.join(root, name), {
      recursive: true,
      filter: (source) => {
        const stat = fs.lstatSync(source);
        return stat.isDirectory() ? path.basename(source) !== 'node_modules' : stat.isFile() && SOURCE_FILE.test(source);
      },
    });
  for (const entry of fs.readdirSync(REPO_ROOT, { withFileTypes: true })) {
    if (entry.isDirectory() && (entry.name.startsWith('.') || ['node_modules', 'dist', 'models', 'coverage'].includes(entry.name))) continue;
    if (entry.isDirectory() || entry.isFile()) copy(entry.name);
  }
  copy('.github');
  return root;
}

/** A root that holds only the given files, for reading what the generator finds in them. */
function rootWith(files: Record<string, string>): string {
  const root = tempDir('hma-cbom-');
  const all = { 'package.json': JSON.stringify({ name: 'planted', version: '0.0.0' }), ...files };
  for (const [file, text] of Object.entries(all)) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), text);
  }
  return root;
}

function usesOf(files: Record<string, string>): Use[] {
  return inventory(rootWith(files)).uses as Use[];
}

const found = (files: Record<string, string>): string[] =>
  usesOf(files).map((u) => `${u.file}:${u.line} ${u.api} ${u.operation} ${u.algorithm}`);

describe('the committed cryptography inventory', () => {
  it('is what the generator writes from the source now', () => {
    const result = run(['--check']);
    expect(result.status, `${result.stderr}\nThe cryptographic calls in the source changed. Run: ${REGENERATE_COMMAND}`).toBe(0);
  });

  it('is a CycloneDX document with nothing in it that differs between two runs', () => {
    const cbom = readCbom(REPO_ROOT);
    expect(cbom.bomFormat).toBe('CycloneDX');
    expect(cbom.specVersion).toBe('1.6');
    expect(cbom.metadata.component.name).toBe('hackmyagent');
    expect(cbom.serialNumber).toBeUndefined();
    expect(cbom.metadata.timestamp).toBeUndefined();
    expect(new Set(cbom.components.map((c) => c['bom-ref'])).size).toBe(cbom.components.length);
  });

  it('says for every use where it is, what it protects and for how long, and how it would be replaced', () => {
    const uses = usesIn(readCbom(REPO_ROOT));
    expect(uses.length).toBeGreaterThan(50);
    const lineCounts = new Map<string, number>();
    for (const use of uses) {
      const ref = use['bom-ref'];
      const { location, line } = at(use);
      if (!lineCounts.has(location)) lineCounts.set(location, fs.readFileSync(path.join(REPO_ROOT, location), 'utf-8').split('\n').length);
      expect(line, ref).toBeGreaterThanOrEqual(1);
      expect(line, ref).toBeLessThanOrEqual(lineCounts.get(location) as number);
      expect(['algorithm', 'protocol'], ref).toContain(use.cryptoProperties?.assetType);
      expect(use.name, ref).not.toBe('not classified');
      expect(property(use, 'operation'), ref).not.toBe('not classified');
      expect(property(use, 'family'), ref).not.toBe('not classified');
      for (const name of ['library', 'library-offers', 'protects', 'trusted-for', 'algorithm-named-in', 'replacement']) {
        expect(property(use, name), `${ref} has no ${name}; add a record to ${RECORDS_PATH}`).toBeTruthy();
        expect(property(use, name), `${ref} has no ${name}; add a record to ${RECORDS_PATH}`).not.toBe('not recorded');
      }
      expect(['classical only', 'post-quantum', 'hybrid', 'not verified', 'no cryptography'], ref).toContain(property(use, 'kind'));
      expect(['yes', 'no', 'not verified'], ref).toContain(property(use, 'replaceable'));
      expect(property(use, 'replacement')?.startsWith(CANNOT_REPLACE), ref).toBe(property(use, 'replaceable') === 'no');
    }
  });

  it('counts at the top what it lists below, and names three uses that are in the list', () => {
    const cbom = readCbom(REPO_ROOT);
    const uses = usesIn(cbom);
    const counts = cbom.metadata.properties.filter((p) => p.name.startsWith('hackmyagent:count:'));
    for (const { name, value } of counts) {
      const label = name.slice('hackmyagent:count:'.length);
      const expected = label.startsWith('cannot be replaced')
        ? uses.filter((u) => property(u, 'replaceable') === 'no').length
        : uses.filter((u) => property(u, 'family') === label).length;
      expect(Number(value), label).toBe(expected);
    }
    const labels = counts.map((c) => c.name.slice('hackmyagent:count:'.length));
    for (const family of ['classical signature', 'post-quantum', 'hybrid', 'symmetric', 'hash', 'key derivation', 'transport']) expect(labels).toContain(family);
    const longest = cbom.metadata.properties.filter((p) => p.name === 'hackmyagent:trusted-longest').map((p) => p.value);
    expect(longest).toHaveLength(3);
    for (const ref of longest) expect(uses.some((u) => u['bom-ref'] === ref), ref).toBe(true);
  });

  it('has one row on the page for every use, with the same file, line and kind', () => {
    const page = fs.readFileSync(path.join(REPO_ROOT, TABLE_PATH), 'utf-8');
    const rows = page.split('\n').filter((line) => /^\| `[^`]+:\d+` in /.test(line));
    const uses = usesIn(readCbom(REPO_ROOT));
    expect(rows).toHaveLength(uses.length);
    uses.forEach((use, index) => {
      expect(rows[index]).toContain(`\`${at(use).location}:${at(use).line}\``);
      expect(rows[index]).toContain(`| ${property(use, 'kind')} |`);
    });
  });

  it('says of a digest kept under the name of its algorithm that it can be replaced, and counts it so', () => {
    const cbom = readCbom(REPO_ROOT);
    const file = 'src/hardening/backup-store.ts';
    const source = fs.readFileSync(path.join(REPO_ROOT, file), 'utf-8').split('\n');
    const recorded = usesIn(cbom).filter((u) => at(u).location === file && at(u).symbol === 'BackupStore.recordCreatedFiles');
    // The function hashes twice: once into the `sha256` member of a created file, once into `fixedFileHashes`.
    const named = recorded.filter((u) => /^\s*sha256:\s*crypto\.createHash\('sha256'\)/.test(source[at(u).line - 1]));
    const bare = recorded.filter((u) => !named.includes(u));
    expect(named).toHaveLength(1);
    expect(bare).toHaveLength(1);
    expect(source.slice(at(bare[0]).line, at(bare[0]).line + 4).join('\n')).toContain('Object.defineProperty(hashes, rel, { value: sha256');
    expect(property(named[0], 'replaceable')).toBe('yes');
    expect(property(named[0], 'algorithm-named-in')).toContain('the `sha256` member of each created file');
    expect(property(named[0], 'replacement')?.startsWith(CANNOT_REPLACE)).toBe(false);
    expect(property(bare[0], 'replaceable')).toBe('no');
    expect(property(bare[0], 'algorithm-named-in')).toContain('`fixedFileHashes`');

    const cannot = usesIn(cbom).filter((u) => property(u, 'replaceable') === 'no').length;
    const page = fs.readFileSync(path.join(REPO_ROOT, TABLE_PATH), 'utf-8');
    expect(page).toContain(`\n${cannot} uses have one algorithm in the code and no name of it in the data they store or\n`);
    expect(page.split('\n').filter((line) => /^\| `[^`]+:\d+` in /.test(line) && line.includes('| no: ')).length).toBe(cannot);
  });

  it('lists a rule that looks for a key, a test and a vendored file apart, each marked as such', () => {
    const cbom = readCbom(REPO_ROOT);
    const apart = new Map(cbom.components.filter((c) => c.type === 'file').map((c) => [c.name, property(c, 'listed-apart')]));
    expect(apart.get('src/hardening/embedded-private-key.ts')).toBe('detection rule or message');
    expect(apart.get('__tests__/hardening/cred-002-public-key-pem.test.ts')).toBe('test code or fixture');
    expect(apart.get('vendor/agent-threat-matrix/pin.json')).toBe('vendored file');
    for (const use of usesIn(cbom)) expect(at(use).location).not.toMatch(/^(__tests__|test|vendor)\/|\.test\.ts$/);
  });
});

describe('the rules that look for an API key or a token of another party', () => {
  const apartIn = (cbom: Cbom): Map<string, Component> => new Map(cbom.components.filter((c) => c.type === 'file').map((c) => [c.name, c]));
  const namesOf = (component: Component | undefined): string[] => (component ? (property(component, 'names') ?? '').split('; ') : []);

  it('are listed apart in the committed inventory, each file with the keys and tokens it looks for', () => {
    const apart = apartIn(readCbom(REPO_ROOT));
    const expected: Record<string, string[]> = {
      'src/scanner/external-scanner.ts': ['AWS access key ID', 'Anthropic API key', 'GitHub personal access token', 'OpenAI legacy key', 'OpenAI project key'],
      'src/semantic/structural/mcp-config.ts': ['AWS access key ID', 'GitHub personal access token', 'Google API key', 'OpenAI legacy key', 'Slack token', 'bearer token'],
      'src/nanomind-core/security/defense-in-depth.ts': [
        'AWS access key ID', 'AWS secret access key', 'Anthropic API key', 'GitHub personal access token', 'GitLab personal access token', 'Google API key',
        'Hugging Face token', 'OpenAI legacy key', 'OpenAI project key', 'Slack token', 'npm access token', 'password, secret, token or key named by word',
      ],
      'src/semantic/structural/secret-args.ts': ['bearer token', 'password, secret, token or key named by word'],
    };
    // The names are the labels of the registry of credential shapes, which lists itself with every one of them.
    const registry = fs.readFileSync(path.join(REPO_ROOT, 'src/types/credential-format.ts'), 'utf-8');
    const labels = [...registry.slice(registry.indexOf('export const CREDENTIAL_SHAPES')).matchAll(/^ {4}label: '([^']+)',$/gm)].map((m) => m[1]);
    expect(labels.length).toBeGreaterThanOrEqual(20);
    expected['src/types/credential-format.ts'] = labels;
    for (const names of Object.values(expected)) for (const name of names) expect(name === 'bearer token' || / named by word$/.test(name) || labels.includes(name), name).toBe(true);
    for (const [file, names] of Object.entries(expected)) {
      expect(apart.get(file), file).toBeDefined();
      expect(property(apart.get(file) as Component, 'listed-apart'), file).toBe('detection rule or message');
      for (const name of names) expect(namesOf(apart.get(file)), file).toContain(name);
    }
    const page = fs.readFileSync(path.join(REPO_ROOT, TABLE_PATH), 'utf-8');
    for (const file of Object.keys(expected)) expect(page).toContain(`| \`${file}\` | ${namesOf(apart.get(file)).join('; ')} |`);
  });

  it('are listed apart for every file of the source that holds a pattern with the start of a key or token', () => {
    // Read here with a search of the text, not with the generator's parser: each
    // file under src with one of these starts in a regular expression is listed.
    const starts = /\/[^\n]*(?:sk-ant-|sk-proj-|sk-\[|AKIA\[|gh[pousr]_\[|github_pat_\[|glpat-\[|hf_\[|npm_\[|AIza\[|xox\[)/;
    const apart = apartIn(readCbom(REPO_ROOT));
    const holding: string[] = [];
    const walk = (dir: string): void => {
      for (const entry of fs.readdirSync(path.join(REPO_ROOT, dir), { withFileTypes: true })) {
        const child = `${dir}/${entry.name}`;
        if (entry.isDirectory()) walk(child);
        else if (/\.ts$/.test(entry.name) && !/\.(test|d)\.ts$/.test(entry.name)) {
          const code = fs.readFileSync(path.join(REPO_ROOT, child), 'utf-8').split('\n').filter((line) => !/^\s*(\/\/|\*|\/\*)/.test(line));
          if (code.some((line) => starts.test(line))) holding.push(child);
        }
      }
    };
    walk('src');
    expect(holding.length).toBeGreaterThanOrEqual(8);
    for (const file of holding) {
      expect(property(apart.get(file) as Component, 'listed-apart'), file).toBe('detection rule or message');
      expect(namesOf(apart.get(file)).some((name) => /\b(key|token)\b/.test(name)), file).toBe(true);
    }
  });

  it('are read by the shapes of the registry in a pattern and in a text, are not uses, and a word for a secret counts in a pattern only', () => {
    const shape = (label: string, guards: string[]): string => `  { kind: 'vendor', label: ${JSON.stringify(label)}, guards: ${JSON.stringify(guards)} },`;
    const registry = [
      'export const CREDENTIAL_SHAPES: readonly unknown[] = [',
      shape('Anthropic API key', ['sk-ant']), shape('OpenAI legacy key', ['sk-[']), shape('GitLab personal access token', ['glpat-']),
      shape('npm access token', ['npm_']), shape('Slack token', ['xox']), shape('A shape added tomorrow', ['zz9_']),
      '];',
    ].join('\n');
    const files = {
      'src/rules.ts': 'export const RULES = [/sk-ant-api\\d{2}-[a-zA-Z0-9_-]{20,}/, /sk-[a-zA-Z0-9]{48,}/, /glpat-[a-zA-Z0-9_-]{20,}/, /Bearer\\s+[a-zA-Z0-9._-]{20,}/];\n',
      'src/heads.ts': "export const HEADS = ['xox[abprs]-', 'zz9_'];\nexport const other = 'pnpm_ and boxox are longer words';\n",
      'src/words.ts': "export const NAMED = /(?:password|api[_-]?key)\\s*[=:]/i;\n",
      'src/message.ts': "export const text = 'Enter the password, then the token and the API key.';\n",
    };
    const listed = (root: string): string[] => {
      expect(run(['--root', root]).status).toBe(0);
      const cbom = readCbom(root);
      expect(usesIn(cbom)).toEqual([]);
      return cbom.components.map((c) => `${c.name}: ${property(c, 'listed-apart')}: ${property(c, 'names')}`);
    };
    expect(listed(rootWith({ ...files, 'src/types/credential-format.ts': registry }))).toEqual([
      'src/heads.ts: detection rule or message: A shape added tomorrow; Slack token',
      'src/rules.ts: detection rule or message: Anthropic API key; GitLab personal access token; OpenAI legacy key; bearer token',
      'src/types/credential-format.ts: detection rule or message: A shape added tomorrow; Anthropic API key; GitLab personal access token; ' +
        'OpenAI legacy key; Slack token; npm access token',
      'src/words.ts: detection rule or message: password, secret, token or key named by word',
    ]);
    // A tree with no registry names no shape: the generator itself holds none.
    expect(listed(rootWith(files))).toEqual([
      'src/rules.ts: detection rule or message: bearer token',
      'src/words.ts: detection rule or message: password, secret, token or key named by word',
    ]);
  });
});

describe('a change that is not in the committed inventory', () => {
  let root: string;
  beforeAll(() => {
    // That the copy itself is up to date is held by the last test of this block.
    root = copyOfRepository();
  });

  /** Runs `body` with one file of the copy changed, then puts the file back. */
  function withChange(file: string, change: (text: string) => string, body: (changed: string) => void): void {
    const target = path.join(root, file);
    const before = fs.readFileSync(target, 'utf-8');
    const changed = change(before);
    expect(changed).not.toBe(before);
    fs.writeFileSync(target, changed);
    try {
      body(changed);
    } finally {
      fs.writeFileSync(target, before);
    }
  }

  it('a new hash call fails the check, which names its file and line', () => {
    const planted = "export const plantedDigest = crypto.createHash('sha512').update('planted').digest('hex');";
    withChange('src/plugins/skillguard.ts', (text) => `${text}${text.endsWith('\n') ? '' : '\n'}${planted}\n`, (changed) => {
      const line = changed.split('\n').indexOf(planted) + 1;
      const failed = run(['--check', '--root', root]);
      expect(failed.status).toBe(1);
      expect(failed.stderr).toContain(`not in the inventory: src/plugins/skillguard.ts:${line} hash, SHA-512 (createHash)`);
      expect(failed.stderr).toContain(REGENERATE_COMMAND);
    });
  });

  it('a new use written into the inventory still has no record, which the test above on every use refuses', () => {
    const other = rootWith({ 'src/a.ts': "import { createHash } from 'crypto';\nexport const a = createHash('sha256');\n" });
    const written = run(['--root', other]);
    expect(written.status, written.stderr).toBe(0);
    expect(written.stdout).toContain(`no record in ${RECORDS_PATH}: "src/a.ts" -> "a/createHash" (line 2)`);
    expect(property(usesIn(readCbom(other))[0], 'protects')).toBe('not recorded');
  });

  it('a committed row pointed at a line that does not exist fails the check', () => {
    const row = usesIn(readCbom(root)).find((c) => at(c).location === 'src/plugins/skillguard.ts') as Component;
    withChange(CBOM_PATH, (text) => {
      const cbom = JSON.parse(text) as Cbom;
      at(cbom.components.find((c) => c['bom-ref'] === row['bom-ref']) as Component).line = 999999;
      return `${JSON.stringify(cbom, null, 2)}\n`;
    }, () => {
      const failed = run(['--check', '--root', root]);
      expect(failed.status).toBe(1);
      expect(failed.stderr).toContain('no longer in the source: src/plugins/skillguard.ts:999999');
      expect(failed.stderr).toContain(`not in the inventory: src/plugins/skillguard.ts:${at(row).line} `);
    });
  });

  it('a call removed from the source fails the check, which names the record left behind', () => {
    withChange('src/store/project-store.ts', (text) => text.replace("createHash('sha256').update(realPath, 'utf8').digest('hex')", 'realPath'), () => {
      const failed = run(['--check', '--root', root]);
      expect(failed.status).toBe(2);
      expect(failed.stderr).toContain('src/store/project-store.ts projectKey/createHash');
    });
  });

  it('a test file and a rule file that are not listed apart fail the check', () => {
    withChange('__tests__/repo/check-docs-prose.test.ts', (text) => `${text}\nexport const planted = require('crypto').randomBytes(8);\n`, () => {
      withChange('src/plugins/skillguard.ts', (text) => `${text}\nexport const planted = /ECDSA/;\n`, () => {
        const failed = run(['--check', '--root', root]);
        expect(failed.status).toBe(1);
        expect(failed.stderr).toContain('to list apart: __tests__/repo/check-docs-prose.test.ts (random: platform random generator at line ');
        expect(failed.stderr).toContain('listed apart with other names: src/plugins/skillguard.ts (ECDSA at line ');
      });
    });
  });

  it('a new rule that looks for a token fails the check, which names its file, the token and the line', () => {
    const planted = 'export const plantedRule = /glpat-[a-zA-Z0-9_-]{20,}/;';
    // One file that is listed apart for nothing yet, and one that is listed with other names.
    for (const [file, message] of [
      ['src/store/project-store.ts', 'not in the inventory, to list apart: src/store/project-store.ts (GitLab personal access token at line '],
      ['src/scanner/external-scanner.ts', 'listed apart with other names: src/scanner/external-scanner.ts ('],
    ]) {
      withChange(file, (text) => `${text}${text.endsWith('\n') ? '' : '\n'}${planted}\n`, (changed) => {
        const line = changed.split('\n').indexOf(planted) + 1;
        const failed = run(['--check', '--root', root]);
        expect(failed.status).toBe(1);
        expect(failed.stderr).toContain(message);
        expect(failed.stderr).toContain(`GitLab personal access token at line ${line}`);
        expect(failed.stderr).toContain(REGENERATE_COMMAND);
      });
    }
  });

  it('two runs write the same bytes, and they are the committed ones', () => {
    const written = (): string[] => {
      const result = run(['--root', root]);
      expect(result.status, result.stderr).toBe(0);
      return [CBOM_PATH, TABLE_PATH].map((file) => fs.readFileSync(path.join(root, file), 'utf-8'));
    };
    const first = written();
    expect(written()).toEqual(first);
    expect(first).toEqual([CBOM_PATH, TABLE_PATH].map((file) => fs.readFileSync(path.join(REPO_ROOT, file), 'utf-8')));
  });
});

describe('what the generator reads as a use', () => {
  it('follows an alias, a promisified or bound function, a destructured name and a renamed module', () => {
    expect(found({
      'src/a.ts': [
        "import nodeCrypto from 'node:crypto';",
        "import * as util from 'util';",
        'const first = util.promisify(nodeCrypto.pbkdf2);',
        'const second = first;',
        "export const a = second('a', 'b', 1000, 32, 'sha512');",
        'const digest = nodeCrypto.createHash.bind(nodeCrypto);',
        "export const b = digest('sha1');",
        'const { randomBytes: bytes, createCipheriv } = nodeCrypto;',
        'export const c = bytes(24);',
        "export const d = (k: Buffer, iv: Buffer) => createCipheriv('aes-128-cbc', k, iv);",
        "export const e = nodeCrypto.generateKeyPairSync('ed25519');",
        "export const f = nodeCrypto['createHmac']('sha384', 'k');",
      ].join('\n'),
    })).toEqual([
      'src/a.ts:5 pbkdf2 derive key PBKDF2-HMAC-SHA-512',
      'src/a.ts:7 createHash hash SHA-1',
      'src/a.ts:9 randomBytes random platform random generator',
      'src/a.ts:10 createCipheriv encrypt AES-128-CBC',
      'src/a.ts:11 generateKeyPairSync generate key Ed25519',
      'src/a.ts:12 createHmac mac HMAC-SHA-384',
    ]);
  });

  it('follows require, a dynamic import, an exported alias and the global Web Crypto object', () => {
    expect(found({
      'src/a.ts': [
        "const { scryptSync: kdf } = require('crypto');",
        "export const a = kdf('a', 'b', 32);",
        'export async function b(): Promise<unknown> {',
        "  const { createSign } = await import('node:crypto');",
        "  return createSign('RSA-SHA256');",
        '}',
        "export const c = (data: Uint8Array) => crypto.subtle.digest('SHA-256', data);",
      ].join('\n'),
      'src/kdf.ts': "import * as crypto from 'crypto';\nexport const stretch = crypto.scryptSync;\n",
      'src/user.ts': "import { stretch as derive } from './kdf';\nexport const a = derive('a', 'b', 32);\n",
    })).toEqual([
      'src/a.ts:2 scryptSync derive key scrypt',
      'src/a.ts:5 createSign sign RSA-SHA256',
      'src/a.ts:7 subtle.digest hash SHA-256',
      'src/user.ts:2 scryptSync derive key scrypt',
    ]);
  });

  it('lists a function handed on without a call, and one it has no row for as not classified', () => {
    expect(found({
      'src/a.ts': [
        "import * as crypto from 'crypto';",
        'export const sizes = [8, 16].map(crypto.randomBytes);',
        'export const a = (crypto as any).someNewPrimitive(1);',
        "import nacl from 'tweetnacl';",
        'export const b = (m: Uint8Array, k: Uint8Array) => nacl.sign.detached(m, k);',
      ].join('\n'),
    })).toEqual([
      'src/a.ts:2 randomBytes random platform random generator',
      'src/a.ts:3 someNewPrimitive not classified set by the key',
      'src/a.ts:5 nacl.sign.detached not classified not classified',
    ]);
  });

  it('reads calls into the dependencies that sign, verify and hash for this code', () => {
    expect(found({
      'src/a.ts': [
        "import { ml_dsa87 } from '@noble/post-quantum/ml-dsa';",
        'export const a = (m: Uint8Array, k: Uint8Array) => ml_dsa87.sign(k, m);',
        "import { AIMCore, verify as check } from '@opena2a/aim-core';",
        'export const b = (aimCore: AIMCore, m: Uint8Array) => aimCore.sign(m);',
        'export const c = (m: Uint8Array) => check(m, m, m);',
        "import { getContributorToken as shared } from '@opena2a/contribute';",
        'const token = shared;',
        'export const d = token();',
        "export * from '@opena2a/aim-sdk/arp';",
      ].join('\n'),
    })).toEqual([
      'src/a.ts:2 ml_dsa87.sign sign ML-DSA-87',
      'src/a.ts:4 AIMCore.sign sign Ed25519',
      'src/a.ts:5 verify verify Ed25519',
      'src/a.ts:7 getContributorToken hash SHA-256',
      'src/a.ts:8 getContributorToken hash SHA-256',
      'src/a.ts:9 export * verify Ed25519 with ML-DSA',
    ]);
  });

  it('reads a call that opens a connection, its protocol and the options that choose version and suites', () => {
    const uses = usesOf({
      'src/a.ts': [
        "import * as http from 'http';",
        "import * as https from 'node:https';",
        "import * as tls from 'tls';",
        "export const a = fetch('https://example.com');",
        'export const b = (url: string) => fetch(`http://localhost${url}`);',
        "export const c = https.get('https://example.com', { minVersion: 'TLSv1.3', rejectUnauthorized: true });",
        'export const d = (secure: boolean, url: string) => {',
        '  const client = secure ? https : http;',
        '  return client.request(url);',
        '};',
        "export const e = tls.connect({ host: 'example.com' });",
        "export const options = { ciphers: 'TLS_AES_256_GCM_SHA384' };",
        'export const f = [fetch];',
      ].join('\n'),
      'src/b.ts': "export const own = (fetch: (u: string) => void) => fetch('https://example.com');\n",
    });
    expect(uses.map((u) => `${u.file}:${u.line} ${u.api} ${u.algorithm}`)).toEqual([
      'src/a.ts:4 fetch TLS',
      'src/a.ts:5 fetch none (plain HTTP)',
      'src/a.ts:6 https.get TLS',
      'src/a.ts:9 http or https.request TLS for an https address, none for an http one',
      'src/a.ts:11 tls.connect TLS',
      'src/a.ts:12 ciphers TLS',
      'src/a.ts:13 fetch TLS for an https address, none for an http one',
    ]);
    expect(uses[2].parameters).toEqual({ minVersion: 'TLSv1.3', rejectUnauthorized: '`true`' });
  });

  it('reads the digest and signing lines of workflows, shell scripts and Dockerfiles, and no comment', () => {
    expect(found({
      '.github/workflows/w.yml': [
        'jobs:', '  publish:', '    permissions:', '      id-token: write', '    steps:', '      - name: Send', '        run: |',
        '          # sha256sum in a comment', '          sha256sum a.tgz', '          npm publish a.tgz --provenance',
      ].join('\n'),
      'Dockerfile': 'RUN sha512sum -c sums\n',
      'tools/sign.sh': 'gpg --detach-sign a.tgz\nopenssl dgst -sha384 a.tgz\n',
    })).toEqual([
      '.github/workflows/w.yml:4 id-token: write ask for a signed token not verified (chosen by the identity provider)',
      '.github/workflows/w.yml:9 digest command hash SHA-256',
      '.github/workflows/w.yml:10 npm publish --provenance sign not verified (chosen by npm and its signing service)',
      'Dockerfile:1 digest command hash SHA-512',
      'tools/sign.sh:1 signing command not classified not classified',
      'tools/sign.sh:2 openssl dgst hash SHA-384',
    ]);
  });

  it('does not list a type, a comment, a string or a name that only resembles the module as a use', () => {
    const root = rootWith({
      'src/a.ts': [
        "import * as crypto from 'crypto';",
        'export type Key = crypto.KeyObject;',
        "// crypto.createHash('sha256') is named here and not called.",
        "export const text = \"crypto.createHash('md5')\";",
        'export const names = crypto.getHashes();',
        'const signer = { sign: (x: string) => x, randomBytes: (n: number) => n };',
        "export const a = signer.sign('x') + signer.randomBytes(4);",
      ].join('\n'),
      'src/a.test.ts': "import * as crypto from 'crypto';\nexport const a = crypto.randomBytes(8);\n",
      'src/vendor/b.ts': "import * as crypto from 'crypto';\nexport const a = crypto.createHash('sha512');\n",
    });
    expect(run(['--root', root]).status).toBe(0);
    const cbom = readCbom(root);
    expect(usesIn(cbom)).toEqual([]);
    expect(cbom.components.map((c) => `${c.name}: ${property(c, 'listed-apart')}: ${property(c, 'names')}`)).toEqual([
      'src/a.test.ts: test code or fixture: random: platform random generator',
      'src/a.ts: detection rule or message: MD5',
      'src/vendor/b.ts: vendored file: SHA-512',
    ]);
  });

  it('gives two calls of one function their own facts when the record names each by its order', () => {
    const source = [
      "import { createHash } from 'crypto';",
      'export function record(a: Buffer, b: Buffer): { sha256: string; bare: string } {',
      "  const sha256 = createHash('sha256').update(a).digest('hex');",
      "  return { sha256, bare: createHash('sha256').update(b).digest('hex') };",
      '}',
    ].join('\n');
    const facts = (records: Record<string, unknown>): string[] => {
      const root = rootWith({ 'src/a.ts': source, [RECORDS_PATH]: JSON.stringify({ 'src/a.ts': records }) });
      const written = run(['--root', root]);
      expect(written.status, written.stderr).toBe(0);
      return usesIn(readCbom(root)).map((u) => `${at(u).line} ${property(u, 'replaceable')}: ${property(u, 'replacement')}`);
    };
    const first = { protects: 'a', trusted: 'kept', namedIn: 'the `sha256` member', replace: 'Write another member.' };
    const second = { protects: 'b', trusted: 'kept', why: 'the `bare` member holds a bare digest', replace: 'raise the version.' };
    expect(facts({ 'record/createHash#1': first, 'record/createHash#2': second })).toEqual([
      '3 yes: Write another member.',
      `4 no: ${CANNOT_REPLACE}raise the version.`,
    ]);
    // A record with no number holds for each call that has no numbered one.
    expect(facts({ 'record/createHash#1': first, 'record/createHash': second })).toEqual([
      '3 yes: Write another member.',
      `4 no: ${CANNOT_REPLACE}raise the version.`,
    ]);
    // A call with neither is left without a record, which the test on every use refuses.
    expect(facts({ 'record/createHash#1': first })).toEqual(['3 yes: Write another member.', '4 not recorded: not recorded']);

    // A numbered record that matches no call stops the program, as any other record that matches none.
    const root = rootWith({ 'src/a.ts': source, [RECORDS_PATH]: JSON.stringify({ 'src/a.ts': { 'record/createHash': second, 'record/createHash#3': first } }) });
    const stopped = run(['--root', root]);
    expect(stopped.status).toBe(2);
    expect(stopped.stderr).toContain('src/a.ts record/createHash#3');
  });

  it('reads what a library offers from its installed files, and says "not verified" for another version', () => {
    const lock = (version: string): string => JSON.stringify({
      packages: { '': { dependencies: { '@noble/post-quantum': version } }, 'node_modules/@noble/post-quantum': { version, integrity: 'sha512-x' } },
    });
    const offered = (version: string): string | undefined => {
      const root = rootWith({ 'package-lock.json': lock(version) });
      expect(run(['--root', root]).status).toBe(0);
      return property(readCbom(root).components.find((c) => c.name === '@noble/post-quantum') as Component, 'library-offers');
    };
    const installed = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'node_modules/@noble/post-quantum/package.json'), 'utf-8')).version as string;
    expect(offered(installed)).toContain('ML-DSA-65');
    expect(offered('0.0.0')).toBe('not verified');
  });
});
