/**
 * `secure` on a Go file that lists SHA-256 digests of development secrets
 * (#1301): the AST-CRED-003 row and the exit code it gives today, with no
 * flag, setting or ignore file that sets a finding aside.
 *
 * The rows of the other widths, names and layouts are held in
 * `__tests__/nanomind-core/ast-cred-003-hex-literals-pinned.test.ts`.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { createSpawnBudget } from '../helpers/spawn-budget';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFresh);

const budget = createSpawnBudget();
const sha256 = (label: string): string => createHash('sha256').update(label).digest('hex');

interface Row { checkId: string; file?: string; line?: number; severity: string; passed?: boolean }

describe('secure on a Go list of SHA-256 digests', { timeout: 0 }, () => {
  it('insecureDevSecretDigests: one high row on the first entry, exit 1', () => {
    const dir = tempDir('hma-go-digests-');
    fs.writeFileSync(
      path.join(dir, 'auth.go'),
      [
        'package auth',
        '',
        '// SHA-256 digests of the development secrets.',
        'var insecureDevSecretDigests = []string{',
        `\t"${sha256('pin:dev-one')}",`,
        `\t"${sha256('pin:dev-two')}",`,
        '}',
        '',
      ].join('\n'),
    );
    const res = budget.run(process.execPath, [BUILT_CLI, 'secure', dir, '--ci', '--json'], {
      env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: tempDir('hma-home-') },
    });
    const findings: Row[] = JSON.parse(String(res.stdout ?? '')).findings;
    expect(
      findings.filter(f => !f.passed && f.checkId === 'AST-CRED-003').map(f => [f.severity, f.file, f.line]),
    ).toEqual([['high', 'auth.go', 5]]);
    expect(res.status).toBe(1);
  });
});
