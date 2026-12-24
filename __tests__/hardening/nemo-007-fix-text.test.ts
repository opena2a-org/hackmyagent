// The fix NEMO-007 prints is an env allowlist a child process can run with:
// PATH, HOME and TMPDIR. The finding and the check definition carry the same
// string.
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { CHECK_DEFINITIONS } from '../../src/hardening/check-definitions';
import { tempDir } from '../helpers/temp-dir';

const FIX = 'env: { PATH: process.env.PATH, HOME: process.env.HOME, TMPDIR: process.env.TMPDIR }';

describe('NEMO-007 fix text', () => {
  it('the NEMO-007 fix lists PATH, HOME and TMPDIR', async () => {
    const dir = tempDir('hma-nemo007-fix-');
    await fs.mkdir(path.join(dir, 'src'), { recursive: true });
    await fs.writeFile(
      path.join(dir, 'src', 'runner.ts'),
      [
        "import { spawn } from 'child_process';",
        "spawn('node', ['server.js'], { env: { ...process.env, EXTRA: '1' } });",
        '',
      ].join('\n'),
    );
    const result = await new HardeningScanner().scan({ targetDir: dir });
    const found = result.findings.filter((f) => f.checkId === 'NEMO-007' && !f.passed);

    expect(found.map((f) => [f.severity, f.file, f.line, f.fix])).toEqual([
      ['high', path.join('src', 'runner.ts'), 2, FIX],
    ]);
    expect(CHECK_DEFINITIONS['NEMO-007'].fix).toBe(FIX);
  }, 120_000);
});
