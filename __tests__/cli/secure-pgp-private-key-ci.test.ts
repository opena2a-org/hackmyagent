/**
 * `secure --ci` exits nonzero on a PGP private-key block in an `.asc` file or
 * in config.yaml, and reports it beside another secret in the same file.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { createSpawnBudget } from '../helpers/spawn-budget';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFresh);

const HEADER = ['-----BEGIN', 'PGP PRIVATE', 'KEY BLOCK-----'].join(' ');
const FOOTER = ['-----END', 'PGP PRIVATE', 'KEY BLOCK-----'].join(' ');
const TOKEN = 'ghp_' + '16C7e42F292c6912E7710c838347Ae178B4a';
const budget = createSpawnBudget();

interface Row { checkId: string; file?: string; line?: number; severity: string }

function secure(target: string): { code: number | null; findings: Row[]; stdout: string } {
  const res = budget.run(process.execPath, [BUILT_CLI, 'secure', target, '--ci', '--json'], {
    env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: tempDir('hma-home-') },
  });
  const stdout = String(res.stdout ?? '');
  return { code: res.status, findings: JSON.parse(stdout).findings, stdout };
}

const cited = (rows: Row[], checkId: string) =>
  rows.filter((f) => f.checkId === checkId).map((f) => [f.severity, f.file, f.line]);

describe('secure --ci on a PGP private key', { timeout: 0 }, () => {
  it('an .asc file: reported, exit 1', () => {
    const dir = tempDir('hma-pgp-ci-asc-');
    fs.writeFileSync(path.join(dir, 'signing.asc'), `${HEADER}\n\nlQOYBGFh\n${FOOTER}\n`);
    const { code, findings } = secure(dir);
    expect(cited(findings, 'CRED-002')).toEqual([['critical', 'signing.asc', 1]]);
    expect(code).toBe(1);
  });

  it('config.yaml: reported, exit 1', () => {
    const dir = tempDir('hma-pgp-ci-yaml-');
    fs.writeFileSync(path.join(dir, 'config.yaml'), `# placeholder\nkey: |\n  ${HEADER}\n\n  lQOYBGFh\n  ${FOOTER}\n`);
    const { code, findings } = secure(dir);
    expect(cited(findings, 'CRED-002')).toEqual([['critical', 'config.yaml', 3]]);
    expect(code).toBe(1);
  });

  it('beside another secret, both are reported and AST-CRED-003 cites the other one', () => {
    const dir = tempDir('hma-pgp-ci-both-');
    const file = path.join(dir, 'config.yaml');
    fs.writeFileSync(file, `name: app\nregion: eu\ntoken: ${TOKEN}\n`);
    const alone = secure(dir);
    expect(cited(alone.findings, 'AST-CRED-003')).toEqual([['critical', 'config.yaml', 3]]);

    // The key block goes on either side of the token.
    const block = `key: |\n  ${HEADER}\n\n  lQOYBGFh\n  ${FOOTER}\n`;
    fs.writeFileSync(file, `${block}token: ${TOKEN}\n`);
    const after = secure(dir);
    expect(cited(after.findings, 'AST-CRED-003')).toEqual([['critical', 'config.yaml', 6]]);
    expect(cited(after.findings, 'CRED-002')).toEqual([['critical', 'config.yaml', 2]]);

    fs.writeFileSync(file, `token: ${TOKEN}\n${block}`);
    const before = secure(dir);
    expect(cited(before.findings, 'AST-CRED-003')).toEqual([['critical', 'config.yaml', 1]]);
    expect(cited(before.findings, 'CRED-002')).toEqual([['critical', 'config.yaml', 3]]);
    expect(before.stdout).not.toContain(TOKEN);
  });
});
