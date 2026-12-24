/**
 * SEC-004 (Hardcoded Connection Strings) reads the postgresql, mongodb+srv
 * and mssql schemes beside mongodb, postgres, mysql, redis and amqp.
 *
 * Each case writes a package.json and a src/db.js whose only content is one
 * connection URL with a user and a password, then reads the SEC-004 finding
 * of a real scan. The package.json depends on express, so the scan types the
 * tree as an `api` project, one of the project types SEC-004 applies to. The
 * URL is joined from its parts when the test runs, so no line of this file
 * holds a whole one.
 */
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';

type Finding = { checkId: string; passed: boolean; severity?: string };

const USER = 'app_user';
const PASSWORD = ['fixture', 'pass', 'word'].join('-');
const HOST = 'db.internal.example';

function connectionUrl(scheme: string): string {
  return scheme + '://' + USER + ':' + PASSWORD + '@' + HOST + '/orders';
}

async function sec004(scheme: string): Promise<Finding[]> {
  const targetDir = tempDir('sec-004-scheme-');
  await fs.writeFile(
    path.join(targetDir, 'package.json'),
    JSON.stringify({ name: 'sec-004-fixture', version: '1.0.0', dependencies: { express: '4.21.2' } }, null, 2) + '\n',
  );
  await fs.mkdir(path.join(targetDir, 'src'));
  await fs.writeFile(
    path.join(targetDir, 'src', 'db.js'),
    'module.exports = { url: ' + JSON.stringify(connectionUrl(scheme)) + ' };\n',
  );

  const result = await new HardeningScanner().scan({ targetDir, autoFix: false });
  const findings = (result.allFindings || result.findings || []) as Finding[];
  return findings.filter(f => f.checkId === 'SEC-004');
}

describe('SEC-004 connection string schemes', () => {
  it('SEC-004 fails on a .js file whose connection string uses the postgresql scheme', async () => {
    const findings = await sec004('postgresql');
    expect(findings).toHaveLength(1);
    expect(findings[0].passed).toBe(false);
    expect(findings[0].severity).toBe('critical');
  });

  it('SEC-004 fails on a .js file whose connection string uses the mongodb+srv scheme', async () => {
    const findings = await sec004('mongodb+srv');
    expect(findings).toHaveLength(1);
    expect(findings[0].passed).toBe(false);
    expect(findings[0].severity).toBe('critical');
  });

  it('SEC-004 fails on a .js file whose connection string uses the mssql scheme', async () => {
    const findings = await sec004('mssql');
    expect(findings).toHaveLength(1);
    expect(findings[0].passed).toBe(false);
    expect(findings[0].severity).toBe('critical');
  });

  it('SEC-004 still fails on a .js file whose connection string uses the postgres scheme', async () => {
    const findings = await sec004('postgres');
    expect(findings).toHaveLength(1);
    expect(findings[0].passed).toBe(false);
    expect(findings[0].severity).toBe('critical');
  });
});
