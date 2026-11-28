// #538. A password in the userinfo of a connection-string URL is a credential.
//
// Before this change the shape was known to the redactor alone: `secure` on a
// file whose only credential was `<scheme>://user:<password>@host` raised no
// AST-CRED finding. These tests pin the detector (the shared matcher and the
// canonical list), the redaction coverage it relies on, the findings the real
// pipeline raises, and the linear cost of the scan.
//
// The schemes are assembled at run time so this file carries no
// connection-string literal. Every password below is synthetic.

import { describe, it, expect } from 'vitest';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import {
  connectionStringPasswordPattern,
  findConnectionStringPassword,
  findCredentialFormatMatch,
  hasCredentialFormat,
} from '../../src/types/credential-format';
import { scanCanonicalCredentialFormatsForTest } from '../../src/nanomind-core/compiler/semantic-compiler';
import { redactSecretsForNanoMind } from '../../src/nanomind-core/security/defense-in-depth';
import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';
import { tempDir } from '../helpers/temp-dir';

const LABEL = 'Connection string password';
const SEP = ':' + '//';
const url = (scheme: string, userinfo: string, rest = 'db.internal:5432/app') => `${scheme}${SEP}${userinfo}@${rest}`;

const PASSWORD = 'Zq8vLm2Rt5Wx';

const reported: Array<[string, string]> = [
  ['postgres with user and password', url('postgres', `svc:${PASSWORD}`)],
  ['mysql', url('mysql', `svc:${PASSWORD}`)],
  ['mongodb', url('mongodb', `svc:${PASSWORD}`, 'cluster0.internal/app')],
  ['redis with an empty user', url('redis', `:${PASSWORD}`, 'cache.internal:6379/0')],
  ['an upper-case scheme', url('POSTGRES', `svc:${PASSWORD}`)],
  ['a short password', url('postgres', 'svc:hunter2')],
  ['a password holding a colon', url('postgres', 'svc:ab:cd12')],
  ['a password holding a dollar sign inside it', url('postgres', 'svc:pa$$w0rd')],
  ['a percent-encoded password', url('postgres', 'svc:p%40ss%23w0rd')],
  ['an IPv6 host', url('postgres', `svc:${PASSWORD}`, '[::1]:5432/app')],
];

const notReported: Array<[string, string]> = [
  ['a URL with no password', url('postgres', 'svc')],
  ['a URL with no userinfo', `postgres${SEP}db.internal:5432/app`],
  ['an empty password', url('postgres', 'svc:')],
  ['a ${VAR} reference', url('postgres', 'svc:${POSTGRES_PASSWORD}')],
  ['a $VAR reference', url('postgres', 'svc:$POSTGRES_PASSWORD')],
  ['a {{var}} template', url('postgres', 'svc:{{db_password}}')],
  ['an <angle> placeholder', url('postgres', 'svc:<password>')],
  ['a %(name)s format field', url('postgres', 'svc:%(password)s')],
  ['a drawn mask', url('postgres', 'svc:********')],
  ['nothing after the @', `postgres${SEP}svc:${PASSWORD}@`],
];

describe('#538: a password in a connection-string URL', () => {
  describe('is reported by the shared matcher and the canonical list', () => {
    for (const [name, value] of reported) {
      it(name, () => {
        const content = `DATABASE_URL = "${value}"\n`;
        const hit = findConnectionStringPassword(content);
        expect(hit, 'shared matcher').toBeDefined();
        expect(hit!.index).toBe(content.indexOf(value));
        expect(findCredentialFormatMatch(content)?.index).toBe(content.indexOf(value));
        expect(hasCredentialFormat(content)).toBe(true);
        expect(scanCanonicalCredentialFormatsForTest(content).map(h => h.label)).toEqual([LABEL]);
      });
    }
  });

  describe('is not reported when the URL carries no literal password', () => {
    for (const [name, value] of notReported) {
      it(name, () => {
        const content = `DATABASE_URL = "${value}"\n`;
        expect(findConnectionStringPassword(content)).toBeUndefined();
        expect(scanCanonicalCredentialFormatsForTest(content)).toEqual([]);
      });
    }
  });

  it('a reference earlier in the file does not hide a password after it', () => {
    const content =
      `A = "${url('postgres', 'svc:${POSTGRES_PASSWORD}')}"\n` + `B = "${url('postgres', `svc:${PASSWORD}`)}"\n`;
    expect(findConnectionStringPassword(content)?.index).toBe(content.indexOf('B = ') + 5);
    expect(scanCanonicalCredentialFormatsForTest(content)).toHaveLength(1);
  });

  it('every URL in a file is its own hit', () => {
    const content = `${url('postgres', `a:${PASSWORD}`)}\n${url('redis', `:${PASSWORD}`)}\n`;
    expect(scanCanonicalCredentialFormatsForTest(content).map(h => h.index)).toEqual([
      0,
      content.indexOf('redis'),
    ]);
  });

  it('a URL before another credential shape does not take its place in the shared matcher', () => {
    // The shared matcher answered with the vendor key before #538, and a
    // caller that skips a hit by its value must still be handed that key.
    const key = `ghp_${'Ab3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6'}`;
    for (const userinfo of [`svc:${PASSWORD}`, `test:${PASSWORD}`]) {
      const content = `A = "${url('postgres', userinfo)}"\nB = "${key}"\n`;
      expect(findCredentialFormatMatch(content), userinfo).toEqual({ value: key, index: content.indexOf(key) });
    }
  });

  it('the match stops at the @, so the host is not part of it', () => {
    const value = url('postgres', `svc:${PASSWORD}`);
    expect(findConnectionStringPassword(value)?.value).toBe(`postgres${SEP}svc:${PASSWORD}@`);
  });

  it('the redactor removes every URL the detector reports', () => {
    // A detected but unredacted password is forwarded after the scanner has
    // confirmed it. Probed in prose, where no key-name rule can help.
    for (const [name, value] of reported) {
      const redacted = redactSecretsForNanoMind(`Deployment note: use ${value} for the job.\n`);
      expect(redacted, name).not.toContain(PASSWORD);
      expect(redacted, name).toContain('[REDACTED_CONNECTION_STRING]');
    }
  });

  it('the canonical evidence names the shape and carries no byte of the password', () => {
    const [hit] = scanCanonicalCredentialFormatsForTest(url('postgres', `svc:${PASSWORD}`));
    expect(hit.evidence).toBe(`${LABEL}: [REDACTED]`);
  });

  it('1 MiB of hostile input scans in under one second', () => {
    const size = 1024 * 1024;
    const scheme = `postgres${SEP}`;
    const hostile = [
      // One scheme, then a password run that never reaches an @.
      scheme + 'a:' + 'b'.repeat(size - scheme.length - 2),
      // A run of user and colon pairs with no @.
      scheme + 'a:'.repeat(Math.ceil(size / 2)).slice(0, size - scheme.length),
      // The scheme repeated with userinfo and no @.
      `${scheme}u:p`.repeat(Math.ceil(size / (scheme.length + 3))).slice(0, size),
      // The scheme glued to itself.
      scheme.repeat(Math.ceil(size / scheme.length)).slice(0, size),
    ];
    for (const content of hostile) {
      expect(content.length).toBe(size);
      const started = performance.now();
      const re = connectionStringPasswordPattern();
      let matches = 0;
      while (re.exec(content) !== null) matches++;
      const found = findConnectionStringPassword(content);
      const elapsed = performance.now() - started;
      expect(matches).toBe(0);
      expect(found).toBeUndefined();
      expect(elapsed, `scan took ${Math.round(elapsed)} ms`).toBeLessThan(1000);
    }
  });

  describe('secure raises a credential finding with no credential noun nearby', () => {
    async function scan(file: string, content: string) {
      const dir = tempDir('hma-538-');
      await writeFile(join(dir, file), content, 'utf-8');
      const result = await runNanoMindScan(dir, []);
      return result.mergedFindings.filter(f => !f.passed);
    }

    for (const [file, content] of [
      ['app.py', `VALUE_A = "${url('postgres', `svc:${PASSWORD}`)}"\n`],
      ['config.yaml', `database:\n  url: ${url('postgres', `svc:${PASSWORD}`)}\n`],
      ['README.md', `# Setup\n\nConnect with ${url('postgres', `svc:${PASSWORD}`)}\n`],
    ] as const) {
      it(`${file}: AST-CRED-003 critical, and no finding carries the password`, async () => {
        const findings = await scan(file, content);
        const ids = findings.map(f => `${f.checkId}:${f.severity}`);
        expect(ids).toContain('AST-CRED-003:critical');
        expect(JSON.stringify(findings)).not.toContain(PASSWORD);
      }, 120_000);
    }

    it('a URL whose password is a ${VAR} reference raises no AST-CRED finding', async () => {
      const findings = await scan('app.py', `VALUE_A = "${url('postgres', 'svc:${POSTGRES_PASSWORD}')}"\n`);
      expect(findings.filter(f => f.checkId.startsWith('AST-CRED-'))).toEqual([]);
    }, 120_000);
  });
});
