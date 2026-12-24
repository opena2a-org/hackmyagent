/**
 * `secure` reads `.sh` files for hardcoded credentials.
 *
 * `SECURITY_RELEVANT_EXTENSIONS` in `src/nanomind-core/scanner-bridge.ts`
 * decides which files reach the credential analyzers. Before `.sh` was added
 * to it, the scan of the fixture below ended at exit 0 with no credential
 * finding; with it, the token on the `export` line is reported and the scan
 * exits 1.
 *
 * TWO LAYERS, as in `credential-scan-source-extensions.test.ts`:
 *
 *   Contract   — the set holds `.sh`. Runs without a build.
 *   End-to-end — the built CLI reports the token in `deploy.sh` and exits 1,
 *                which shows the walk consults the set for this extension.
 *
 * The token is built at run time, the prefix joined in code to 36 hex
 * characters drawn for this run, so no line of this file holds a whole token.
 * The draw is printed, so a failing run can be repeated with the same value.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SECURITY_RELEVANT_EXTENSIONS } from '../../src/nanomind-core/scanner-bridge';
import { assertDistFresh } from '../helpers/dist-freshness';

const REPO_ROOT = join(__dirname, '..', '..');
const CLI = join(REPO_ROOT, 'dist', 'cli.js');

const TOKEN_PREFIX = 'ghp_';

describe('secure reads .sh files for hardcoded credentials', () => {
  it('treats .sh as security-relevant', () => {
    expect(
      SECURITY_RELEVANT_EXTENSIONS.has('.sh'),
      '.sh is not in SECURITY_RELEVANT_EXTENSIONS, so no credential analyzer opens a shell script.',
    ).toBe(true);
  });

  describe('end-to-end', () => {
    // This layer spawns the built CLI, so a checkout that has not built, or
    // whose build is older than src/, fails here and names the command to run.
    beforeAll(assertDistFresh);

    it('reports a ghp_ token on an export line in deploy.sh', () => {
      const hex = randomBytes(18).toString('hex');
      console.log(`credential-scan-shell-extension: seed (the token's 36 hex characters) ${hex}`);
      const token = [TOKEN_PREFIX, hex].join('');

      const dir = mkdtempSync(join(tmpdir(), 'hma-sh-cred-'));
      try {
        writeFileSync(join(dir, 'package.json'), '{"name":"x","version":"1.0.0"}');
        writeFileSync(join(dir, 'deploy.sh'), `export GITHUB_TOKEN="${token}"\n`);
        const run = spawnSync(process.execPath, [CLI, 'secure', '--ci'], {
          cwd: dir,
          encoding: 'utf-8',
          timeout: 120_000,
        });
        const output = `${run.stdout ?? ''}${run.stderr ?? ''}`;
        expect(
          output,
          `no credential finding for deploy.sh (seed ${hex}).\n\n${output.slice(0, 2000)}`,
        ).toMatch(/hardcoded secret|credentials in non-env/i);
        expect(run.status, `exit code (seed ${hex}).\n\n${output.slice(0, 2000)}`).toBe(1);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    });
  });
});
