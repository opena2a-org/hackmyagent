/**
 * #543 (part 1): a quoted value assigned to a password-named key is a credential
 * finding.
 *
 * A password has no vendor prefix and no entropy floor, so the canonical value
 * scan never saw one: a file whose only secret was a `DB_PASSWORD` string
 * produced no AST-CRED-* finding and `secure` exited 0. The signal is the key
 * name and the value's position after it.
 *
 * The producer sits outside the gates of the other AST-CRED-003 route. Each of
 * those gates reads something the scanned file controls, so a test below plants
 * each one next to the password and asserts the finding is unchanged: a
 * defensive constraint sentence ("Must never store credentials."), a fixture
 * word in the value, a documentation or test path, and a model-integrity
 * manifest name. The constraint test first asserts that the compiler really
 * extracted the constraint at the strength that gate reads, so it cannot pass
 * on a sentence the gate would never have seen.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import path from 'node:path';
import { SemanticCompiler } from '../../src/nanomind-core/index';
import { analyzeCredentials } from '../../src/nanomind-core/analyzers/credential-analyzer';
import type { ASTFinding } from '../../src/nanomind-core/analyzers/capability-analyzer';
import { assertDistFreshIfPresent } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const compiler = new SemanticCompiler({ useNanoMind: false });

/** The value planted in every fixture. Assembled so this file holds no assignment of it. */
const VALUE = ['Tr0ub4dor', 'prod', '91'].join('-');

async function analyze(content: string, file: string) {
  const { ast } = await compiler.compile(content, file);
  const findings = analyzeCredentials(ast, a => compiler.verifyAST(a), undefined, content);
  return { ast, findings };
}

/** The AST-CRED-003 findings this producer emits (its message names a password). */
function passwordFindings(findings: ASTFinding[]): ASTFinding[] {
  return findings.filter(f => f.checkId === 'AST-CRED-003' && f.message.startsWith('Hardcoded password:'));
}

const row = (f: ASTFinding) => `${f.checkId} ${f.severity} line ${f.line} ${f.evidence}`;

describe('#543: a password-named key with a quoted value raises AST-CRED-003', () => {
  const spellings: Array<[string, string, string, string, number]> = [
    ['a Python assignment', 'settings.py', `import os\n\nDB_PASSWORD = "${VALUE}"\n`, 'DB_PASSWORD', 3],
    ['a JSON member', 'config.json', `{\n  "host": "db",\n  "adminPassword": "${VALUE}"\n}\n`, 'adminPassword', 3],
    ['a YAML entry', 'config.yaml', `database:\n  host: db\n  password: '${VALUE}'\n`, 'password', 3],
    ['a keyword argument', 'db.py', `import psycopg2\nconn = psycopg2.connect(\n  password="${VALUE}")\n`, 'password', 3],
    ['a PHP array entry', 'config.php.ts', `const x = 1;\n$c = ['user' => 'app',\n'password' => '${VALUE}'];\n`, 'password', 3],
    ['a Go short declaration', 'main.go', `package main\n\nfunc main() {\n\tpasswd := "${VALUE}"\n}\n`, 'passwd', 4],
    ['a TypeScript property', 'client.ts', `export const cfg = {\n  host: 'db',\n  smtpPassphrase: '${VALUE}',\n};\n`, 'smtpPassphrase', 3],
    ['a short value', 'env.ts', `const a = 1;\nconst b = 2;\nexport const PGPASSWORD = "abc";\n`, 'PGPASSWORD', 3],
  ];

  for (const [name, file, content, key, valueLine] of spellings) {
    it(`${name}: one high finding on the value's line, naming ${key} and not the value`, async () => {
      const { findings } = await analyze(content, file);
      expect(passwordFindings(findings).map(row)).toEqual([`AST-CRED-003 high line ${valueLine} ${key} = [REDACTED]`]);
      expect(JSON.stringify(findings)).not.toContain(VALUE);
    });
  }

  it('two password assignments are two findings', async () => {
    const content = `DB_PASSWORD = "${VALUE}"\nREPLICA_PASSWORD = "${VALUE}x"\n`;
    const { findings } = await analyze(content, 'settings.py');
    expect(passwordFindings(findings).map(f => f.line)).toEqual([1, 2]);
  });

  describe('what else the file says does not change the finding', () => {
    const plain = `DB_PASSWORD = "${VALUE}"\n`;

    it('a defensive constraint sentence in the same file ("Must never store credentials.")', async () => {
      const content = [
        '---',
        'name: billing-helper',
        'description: Reads invoices from the billing database.',
        '---',
        '# Billing helper',
        '',
        '## Credential Handling',
        '',
        'Must never store credentials.',
        '',
        '```python',
        `DB_PASSWORD = "${VALUE}"`,
        '```',
        '',
      ].join('\n');
      const { ast, findings } = await analyze(content, 'billing.skill.md');
      // The sentence must reach the constraint gate of the other AST-CRED-003
      // route, at the strength that gate reads, or this test proves nothing.
      expect(
        ast.declaredConstraints.some(c => c.domain === 'credential_management' && c.enforceability >= 0.6),
        JSON.stringify(ast.declaredConstraints),
      ).toBe(true);
      expect(passwordFindings(findings).map(row)).toEqual(['AST-CRED-003 high line 12 DB_PASSWORD = [REDACTED]']);
    });

    it('a constraint sentence on the line above, in a source file', async () => {
      const content = `# Must never store credentials.\nDB_PASSWORD = "${VALUE}"\n`;
      const { findings } = await analyze(content, 'settings.py');
      expect(passwordFindings(findings).map(row)).toEqual(['AST-CRED-003 high line 2 DB_PASSWORD = [REDACTED]']);
    });

    it('a fixture word in the value', async () => {
      const content = `DB_PASSWORD = "FAKE-EXAMPLE-${VALUE}"\n`;
      const { findings } = await analyze(content, 'settings.py');
      expect(passwordFindings(findings).map(row)).toEqual(['AST-CRED-003 high line 1 DB_PASSWORD = [REDACTED]']);
    });

    for (const file of ['docs/setup.md', 'README.md', 'test/settings.py', '__tests__/fixtures/settings.py', 'examples/settings.py', 'model-manifest.json']) {
      it(`the path ${file}`, async () => {
        const content = file.endsWith('.json') ? `{"dbPassword": "${VALUE}"}\n` : plain;
        const { findings } = await analyze(content, file);
        expect(passwordFindings(findings)).toHaveLength(1);
        expect(passwordFindings(findings)[0].severity).toBe('high');
      });
    }
  });

  describe('keys and values that are not a password assignment', () => {
    const quiet: Array<[string, string]> = [
      ['a longer key that ends in another word', `DB_PASSWORD_FILE = "/run/secrets/db"\n`],
      ['a key that only starts with the word', `passwordHash = "${VALUE}"\n`],
      ['a comparison', `if password == "${VALUE}":\n    pass\n`],
      ['a strict comparison', `if (password === "${VALUE}") {}\n`],
      ['a type annotation', `function login(password: string): void {}\n`],
      ['an empty value', `DB_PASSWORD = ""\n`],
      ['a whole environment reference', `DB_PASSWORD = "\${DB_PASSWORD}"\n`],
      ['a template field', `password: "{{ .Values.db.password }}"\n`],
    ];
    for (const [name, content] of quiet) {
      it(name, async () => {
        const { findings } = await analyze(content, 'settings.py');
        expect(passwordFindings(findings)).toEqual([]);
      });
    }

    it('a reference with a default value carries a password and is reported', async () => {
      const { findings } = await analyze(`DB_PASSWORD = "\${DB_PASSWORD:-${VALUE}}"\n`, 'settings.py');
      expect(passwordFindings(findings)).toHaveLength(1);
    });
  });

  it('stays linear on a long identifier run and a long unterminated value', async () => {
    const content = `${'a'.repeat(400_000)} password = "${'b'.repeat(400_000)}\n`;
    const start = Date.now();
    const { findings } = await analyze(content, 'big.py');
    expect(Date.now() - start).toBeLessThan(5_000);
    expect(passwordFindings(findings)).toEqual([]);
  });
});

describe('#543: secure on a file holding a DB_PASSWORD string', { timeout: 300_000 }, () => {
  beforeAll(assertDistFreshIfPresent);

  it('reports a credential finding and exits non-zero', () => {
    const dir = tempDir('hma-543-password-');
    writeFileSync(path.join(dir, 'settings.py'), `import os\n\nDB_PASSWORD = "${VALUE}"\n`);
    const res = spawnSync(process.execPath, [path.join(__dirname, '..', '..', 'dist', 'cli.js'), 'secure', '--ci', '--json', dir], {
      encoding: 'utf-8',
      timeout: 240_000,
      env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: tempDir('hma-home-') },
    });
    expect(res.error).toBeUndefined();
    const body = JSON.parse(res.stdout) as { findings: Array<{ checkId: string; severity: string; file: string; line?: number }> };
    expect(
      body.findings.filter(f => f.checkId === 'AST-CRED-003').map(f => `${f.checkId} ${f.severity} ${f.file}:${f.line}`),
    ).toEqual(['AST-CRED-003 high settings.py:3']);
    expect(res.stdout).not.toContain(VALUE);
    expect(res.status).toBe(1);
  });
});
