// #538. The URL-password value tests in src/types/url-password.ts are read by
// two checks: SEM-CRED-001 (src/semantic/structural/credential-context.ts) and
// the AST-CRED-003 finding for a connection-string password
// (src/nanomind-core/analyzers/credential-analyzer.ts).
//
// `isReportedUrlPassword` states in one call what SEM-CRED-001 decides in
// several steps. This file holds the two to the same answer on every row of
// one table: a password is "Password embedded in URL" to SEM-CRED-001 exactly
// when `isReportedUrlPassword` is true.
//
// The scheme is assembled at run time so this file carries no
// connection-string literal. Every password below is synthetic.

import { describe, it, expect } from 'vitest';
import { CredentialContextAnalyzer } from '../../src/semantic/structural/credential-context';
import type { AnalysisFile } from '../../src/semantic/types';
import { isReportedUrlPassword } from '../../src/types/url-password';

const SEP = ':' + '//';
const DEPLOYED = 'db.prod.acme.io:5432/app';

// [name, password, the URL text after the @, reported at the file's severity]
const rows: Array<[string, string, string, boolean]> = [
  ['a mixed-case password', 'Zq8vLm2Rt5Wx', DEPLOYED, true],
  ['a short password', 'hunter2', DEPLOYED, true],
  ['a numeric password', '12345678', DEPLOYED, true],
  ['the word default', 'default', DEPLOYED, true],
  ['a password that contains a default word', 'changeme-prod', DEPLOYED, true],
  ['a mixed-case value behind a placeholder word', 'your-8Kd9fLm2QpXv7Zr4', DEPLOYED, true],
  ['a dictionary default on a deployed host', 'changeme', DEPLOYED, true],
  ['a dictionary default on localhost', 'changeme', 'localhost:5432/app', false],
  ['a dictionary default on a single-label host', 'password', 'db/app', false],
  ['a dictionary default on a reserved example name', 'password', 'db.example.com/app', false],
  ['a ${VAR} reference', '${DB_PASSWORD}', DEPLOYED, false],
  ['a $VAR reference', '$DB_PASSWORD', DEPLOYED, false],
  ['two characters', 'pw', DEPLOYED, false],
  ['an angle placeholder', '<password>', DEPLOYED, false],
  ['a worded placeholder', 'your-password-here', DEPLOYED, false],
  ['the mask REDACTED', 'REDACTED', DEPLOYED, false],
  ['a drawn mask', '********', DEPLOYED, false],
  ['a form blank', '_'.repeat(12), DEPLOYED, false],
];

const analyzer = new CredentialContextAnalyzer();

function embeddedPasswordFindings(password: string, hostPart: string) {
  const file: AnalysisFile = {
    path: 'config.json',
    type: 'config_file',
    content: `postgres${SEP}svc:${password}@${hostPart}\n`,
    truncated: false,
  };
  return analyzer
    .analyze([file])
    .filter((f) => f.id === 'SEM-CRED-001' && f.title === 'Password embedded in URL');
}

describe('#538: isReportedUrlPassword and SEM-CRED-001 give one answer', () => {
  for (const [name, password, hostPart, expected] of rows) {
    it(`${name}: ${expected ? 'reported' : 'not reported'} by both`, () => {
      expect(isReportedUrlPassword(password, hostPart)).toBe(expected);
      expect(embeddedPasswordFindings(password, hostPart)).toHaveLength(expected ? 1 : 0);
    });
  }

  it('the table holds both answers', () => {
    expect(rows.some((r) => r[3])).toBe(true);
    expect(rows.some((r) => !r[3])).toBe(true);
  });
});
