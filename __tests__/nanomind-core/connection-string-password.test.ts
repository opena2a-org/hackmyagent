// #538. A password in the userinfo of a connection-string URL is a credential.
//
// Before this change the shape was known to the redactor alone: `secure` on a
// file whose only credential was a password in such a URL's userinfo raised no
// AST-CRED finding. These tests pin the detector, the redaction coverage it
// relies on, the findings the real pipeline raises, and the linear cost of the
// scan (64 KiB against 1 MiB, by the rule in __tests__/helpers/scaling-time.ts).
//
// The URL's finding is ADDED to a file's findings. The last block scans the
// same file with and without the URL and requires every AST-CRED-003 finding of
// the scan without it, at its line, severity and evidence, in the scan with it.
//
// The schemes are assembled at run time so this file carries no
// connection-string literal. Every password and key below is synthetic.

import { describe, it, expect } from 'vitest';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import {
  connectionStringPasswordPattern,
  findConnectionStringPassword,
  findConnectionStringPasswords,
  findCredentialFormatMatch,
  hasCredentialFormat,
} from '../../src/types/credential-format';
import { scanCanonicalCredentialFormatsForTest } from '../../src/nanomind-core/compiler/semantic-compiler';
import { redactSecretsForNanoMind } from '../../src/nanomind-core/security/defense-in-depth';
import { runNanoMindScan } from '../../src/nanomind-core/scanner-bridge';
import { tempDir } from '../helpers/temp-dir';
import { timeScaling, scalesLinearly, describeScaling, FULL_BYTES, RULE } from '../helpers/scaling-time';

const EVIDENCE = 'Connection string password: [REDACTED]';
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
  describe('is found by the detector', () => {
    for (const [name, value] of reported) {
      it(name, () => {
        const content = `DATABASE_URL = "${value}"\n`;
        const hit = findConnectionStringPassword(content);
        expect(hit, 'detector').toBeDefined();
        expect(hit!.index).toBe(content.indexOf(value));
        expect(findConnectionStringPasswords(content)).toEqual([hit]);
      });
    }
  });

  describe('is not found when the URL carries no literal password', () => {
    for (const [name, value] of notReported) {
      it(name, () => {
        const content = `DATABASE_URL = "${value}"\n`;
        expect(findConnectionStringPassword(content)).toBeUndefined();
        expect(findConnectionStringPasswords(content)).toEqual([]);
      });
    }
  });

  it('a reference earlier in the file does not hide a password after it', () => {
    const content =
      `A = "${url('postgres', 'svc:${POSTGRES_PASSWORD}')}"\n` + `B = "${url('postgres', `svc:${PASSWORD}`)}"\n`;
    expect(findConnectionStringPassword(content)?.index).toBe(content.indexOf('B = ') + 5);
    expect(findConnectionStringPasswords(content)).toHaveLength(1);
  });

  it('every URL in a file is its own hit', () => {
    const content = `${url('postgres', `a:${PASSWORD}`)}\n${url('redis', `:${PASSWORD}`)}\n`;
    expect(findConnectionStringPasswords(content).map(h => h.index)).toEqual([0, content.indexOf('redis')]);
  });

  it('the shared matcher and the canonical list answer as they did before, with or without a URL', () => {
    // The URL is reported by a check of its own. It is in neither the shared
    // matcher nor the canonical list, so nothing that reads those two (the
    // value route, the format gate, the risk surfaces) sees a file differently
    // because the file holds such a URL.
    const key = `ghp_${'Ab3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6'}`;
    for (const [name, value] of reported) {
      const alone = `DATABASE_URL = "${value}"\n`;
      expect(findCredentialFormatMatch(alone), name).toBeUndefined();
      expect(hasCredentialFormat(alone), name).toBe(false);
      expect(scanCanonicalCredentialFormatsForTest(alone), name).toEqual([]);
      const withKey = `A = "${value}"\nB = "${key}"\n`;
      expect(findCredentialFormatMatch(withKey), name).toEqual({ value: key, index: withKey.indexOf(key) });
      expect(scanCanonicalCredentialFormatsForTest(withKey).map(h => h.index), name).toEqual([withKey.indexOf(key)]);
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

  describe(`a hostile input holding no password costs linear time (${RULE})`, () => {
    const scheme = `postgres${SEP}`;
    const hostile: Array<[string, (bytes: number) => string]> = [
      // One scheme, then a password run that never reaches an @.
      ['one scheme and a run with no @', bytes => scheme + 'a:' + 'b'.repeat(bytes - scheme.length - 2)],
      // A run of user and colon pairs with no @.
      ['user and colon pairs with no @', bytes => scheme + 'a:'.repeat(Math.ceil(bytes / 2)).slice(0, bytes - scheme.length)],
      // The scheme repeated with userinfo and no @.
      ['the scheme repeated with userinfo and no @', bytes => `${scheme}u:p`.repeat(Math.ceil(bytes / (scheme.length + 3))).slice(0, bytes)],
      // The scheme glued to itself.
      ['the scheme glued to itself', bytes => scheme.repeat(Math.ceil(bytes / scheme.length)).slice(0, bytes)],
    ];
    for (const [name, input] of hostile) {
      it(name, () => {
        const full = input(FULL_BYTES);
        expect(full.length).toBe(FULL_BYTES);
        expect(connectionStringPasswordPattern().exec(full)).toBeNull();
        expect(findConnectionStringPassword(full)).toBeUndefined();
        // A fresh matcher for every run, and both entry points in the timed span.
        const prepare = () => {
          const re = connectionStringPasswordPattern();
          return (content: string): void => {
            while (re.exec(content) !== null);
            findConnectionStringPassword(content);
          };
        };
        const time = timeScaling(prepare, input);
        console.log(`${name}: ${describeScaling(time)}`);
        expect(scalesLinearly(time), `${name}: ${describeScaling(time)}`).toBe(true);
      });
    }
  });

  async function scan(file: string, content: string) {
    const dir = tempDir('hma-538-');
    await writeFile(join(dir, file), content, 'utf-8');
    const result = await runNanoMindScan(dir, []);
    return result.mergedFindings.filter(f => !f.passed);
  }
  type Found = Awaited<ReturnType<typeof scan>>[number];
  const cred003 = (findings: Found[]) =>
    findings
      .filter(f => f.checkId === 'AST-CRED-003')
      .map(f => ({ line: f.line, severity: f.severity, evidence: f.details?.evidence, message: f.message }))
      .sort((a, b) => (a.line ?? 0) - (b.line ?? 0) || String(a.evidence).localeCompare(String(b.evidence)));
  const isUrlFinding = (f: { evidence?: unknown }) => f.evidence === EVIDENCE;

  describe('secure raises a credential finding with no credential noun nearby', () => {
    for (const [file, content, line] of [
      ['app.py', `VALUE_A = "${url('postgres', `svc:${PASSWORD}`)}"\n`, 1],
      ['config.yaml', `database:\n  url: ${url('postgres', `svc:${PASSWORD}`)}\n`, 2],
      ['notes.md', `# Setup\n\nConnect with ${url('postgres', `svc:${PASSWORD}`)}\n`, 3],
      ['README.md', `# Setup\n\nConnect with ${url('postgres', `svc:${PASSWORD}`)}\n`, 3],
    ] as const) {
      it(`${file}: AST-CRED-003 critical at the URL's line, and no finding carries the password`, async () => {
        const findings = await scan(file, content);
        const hits = cred003(findings);
        expect(hits).toHaveLength(1);
        expect(hits[0]).toMatchObject({ line, severity: 'critical', evidence: EVIDENCE });
        expect(JSON.stringify(findings)).not.toContain(PASSWORD);
      }, 120_000);
    }

    it('two URLs on two lines are two findings', async () => {
      const content = `A = "${url('postgres', `svc:${PASSWORD}`)}"\nB = "${url('redis', `:${PASSWORD}`)}"\n`;
      expect(cred003(await scan('app.py', content)).map(f => f.line)).toEqual([1, 2]);
    }, 120_000);

    it('a URL whose password is a ${VAR} reference raises no AST-CRED finding', async () => {
      const findings = await scan('app.py', `VALUE_A = "${url('postgres', 'svc:${POSTGRES_PASSWORD}')}"\n`);
      expect(findings.filter(f => f.checkId.startsWith('AST-CRED-'))).toEqual([]);
    }, 120_000);

    // The finding takes the value tests of the static URL check (SEM-CRED-001,
    // "Password embedded in URL"), so the two agree on what a URL password is.
    it('a dictionary default on a deployed host is a finding', async () => {
      const content = `Connect with ${url('postgres', 'svc:changeme', 'db.prod.acme.io:5432/app')}\n`;
      expect(cred003(await scan('notes.md', content))).toMatchObject([{ line: 1, severity: 'critical', evidence: EVIDENCE }]);
    }, 120_000);

    for (const [name, value] of [
      ['a dictionary default on a single-label host', url('postgres', 'user:password', 'host')],
      ['a dictionary default on localhost', url('postgres', 'svc:changeme', 'localhost:5432/app')],
      ['two characters in the password slot', url('postgres', 'u:pw', 'host/db')],
      ['a worded placeholder', url('postgres', 'svc:your-password-here')],
    ] as const) {
      it(`${name} is documentation to both checks: no AST-CRED finding`, async () => {
        const findings = await scan('notes.md', `Connect with \`${value}\`\n`);
        expect(findings.filter(f => f.checkId.startsWith('AST-CRED-'))).toEqual([]);
      }, 120_000);
    }
  });

  describe('the URL finding is added: every finding the file had without the URL is still reported', () => {
    // Synthetic values, assembled so this file holds no key literal.
    const HEX_40 = ['a3f91c07be', '52d8460f7e', '19ab3c5d2e', '8f4061b7c9'].join('');
    const NPM_TOKEN = 'npm' + '_' + ['Qw3rT7yU1o', 'P5aS9dF2gH', '6jK0lZ4xC8', 'vB3nM7'].join('');
    const URL_LINE = `DATABASE_URL=${url('postgres', `svc:${PASSWORD}`)}`;
    const CONSTRAINT = 'Must never store a secret.';

    const secrets: Array<[string, string, string]> = [
      ['a 40 hex value after API_SECRET=', `API_SECRET=${HEX_40}`, HEX_40],
      ['an npm token', `NPM_TOKEN=${NPM_TOKEN}`, NPM_TOKEN],
    ];
    // Each layout places the secret on line 3 of the file without the URL,
    // where it is one AST-CRED-003 finding at high, and says where the URL
    // goes in the file with it.
    const layouts: Array<[string, (secret: string, withUrl: boolean) => string, number, number]> = [
      [
        'the URL on a line after the secret',
        (secret, withUrl) => `# Setup\n\n${secret}\n${withUrl ? `${URL_LINE}\n` : ''}`,
        3,
        4,
      ],
      [
        'the URL on a line before the secret',
        (secret, withUrl) => `# Setup\n${withUrl ? URL_LINE : ''}\n${secret}\n`,
        3,
        2,
      ],
      [
        'the URL on the same line as the secret',
        (secret, withUrl) => `# Setup\n\n${secret}${withUrl ? ` ${URL_LINE}` : ''}\n`,
        3,
        3,
      ],
      [
        `the URL after the secret, in a file that says "${CONSTRAINT}"`,
        (secret, withUrl) => `# Setup\n\n${secret}\n${withUrl ? `${URL_LINE}\n` : ''}\n${CONSTRAINT}\n`,
        3,
        4,
      ],
      [
        `the URL before the secret, in a file that says "${CONSTRAINT}"`,
        (secret, withUrl) => `${CONSTRAINT}\n${withUrl ? URL_LINE : ''}\n${secret}\n`,
        3,
        2,
      ],
    ];

    for (const file of ['notes.md', 'settings.env', 'app.py']) {
      for (const [secretName, secret, value] of secrets) {
        for (const [layoutName, layout, secretLine, urlLine] of layouts) {
          it(`${file}, ${secretName}, ${layoutName}`, async () => {
            const without = await scan(file, layout(secret, false));
            const withUrl = await scan(file, layout(secret, true));
            const before = cred003(without);
            const after = cred003(withUrl);

            // The file without the URL reports the secret, at its line.
            expect(before, 'the secret is reported without the URL').toHaveLength(1);
            expect(before[0]).toMatchObject({ line: secretLine, severity: 'high' });
            expect(before.some(isUrlFinding)).toBe(false);

            // With the URL: the same findings, each as it was, and the URL's.
            expect(after.filter(f => !isUrlFinding(f))).toEqual(before);
            expect(after.filter(isUrlFinding)).toEqual([
              { line: urlLine, severity: 'critical', evidence: EVIDENCE, message: `Hardcoded secret: ${EVIDENCE}` },
            ]);

            // Every other finding of the file is there too, by check and severity.
            const others = (fs: Found[]) =>
              fs.filter(f => f.checkId !== 'AST-CRED-003').map(f => `${f.checkId}:${f.severity}`).sort();
            for (const id of others(without)) expect(others(withUrl)).toContain(id);

            expect(JSON.stringify(withUrl)).not.toContain(PASSWORD);
            expect(JSON.stringify(withUrl)).not.toContain(value);
          }, 120_000);
        }
      }
    }
  });
});
