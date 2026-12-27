/**
 * AGENT-CRED-001, a root prompt file whose name is not in the usual case, and
 * an ignore entry of the person who runs the scan that names that file, on a
 * file system that tells `soul.md` from `SOUL.md`.
 *
 * The root probe asks for each of the four prompt names by its exact
 * spelling, and whether that opens `soul.md` is the file system's decision.
 * Here the probe is made to answer as a case-sensitive file system does on
 * every host, as in agent-cred-001-root-name-case.test.ts: `access` rejects a
 * path whose last part is not spelled that way in its directory's listing. On
 * a case-sensitive host that changes nothing.
 *
 * The cases are those of agent-cred-001-root-name-case-ignore.test.ts, which
 * runs them on the host file system as it is:
 *
 *   - with no entry, the finding is reported under the name on disk, at
 *     medium severity;
 *   - an entry in the spelling on disk sets the finding aside, and the result
 *     names the finding, the count and the entry;
 *   - an entry in another spelling sets nothing aside: the finding is reported
 *     as it is with no entry, and the result lists the entry with no match;
 *   - an ignore file the scan was told not to read decides nothing.
 *
 * These are execution tests against the real scanner; only `access` is
 * narrowed, and every other file-system call is the real one.
 */
import { describe, it, expect, vi } from 'vitest';
import * as fs from 'node:fs';
import * as fsp from 'fs/promises';
import * as path from 'node:path';

vi.mock('fs/promises', async (importOriginal) => {
  const real = await importOriginal<typeof import('fs/promises')>();
  const access: typeof real.access = async (target, mode) => {
    const asPath = String(target);
    const listed = await real.readdir(path.dirname(asPath)).catch(() => null);
    if (listed && !listed.includes(path.basename(asPath))) {
      throw Object.assign(new Error(`ENOENT: no such file or directory, access '${asPath}'`), {
        code: 'ENOENT',
        errno: -2,
        syscall: 'access',
        path: asPath,
      });
    }
    return real.access(target, mode);
  };
  return { ...real, access, default: { ...real, access } };
});

import { HardeningScanner, type ScanOptions } from '../../src/hardening/scanner';
import type { ScanResult } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';

/** Grants shell access and says nothing about protecting credentials. */
const PROMPT = '# Agent\n\nYou may run any shell command the user asks for.\n';

/** [name on disk, the same name in its usual spelling]. */
const NAMES: Array<[string, string]> = [
  ['soul.md', 'SOUL.md'],
  ['claude.md', 'CLAUDE.md'],
  ['System-Prompt.md', 'system-prompt.md'],
  ['SYSTEM-PROMPT.TXT', 'system-prompt.txt'],
];

const ROW = {
  checkId: 'AGENT-CRED-001',
  name: 'No credential output protection in system prompt',
  category: 'agent-credential',
  severity: 'medium',
  count: 1,
};

/** A tree holding one root prompt file, and the person's ignore file if given. */
function project(onDisk: string, hmaignore?: string): string {
  const dir = tempDir('hma-cred-case-cs-');
  fs.writeFileSync(path.join(dir, onDisk), PROMPT);
  if (hmaignore !== undefined) fs.writeFileSync(path.join(dir, '.hmaignore'), hmaignore);
  // The tree holds the prompt under one name only, spelled as written.
  expect(fs.readdirSync(dir).filter((n) => n !== '.hmaignore')).toEqual([onDisk]);
  return dir;
}

function scan(targetDir: string, options: Partial<ScanOptions> = {}): Promise<ScanResult> {
  return new HardeningScanner().scan({ targetDir, autoFix: false, ...options });
}

/** The AGENT-CRED-001 findings the result reports: [file, severity]. */
const reported = (result: ScanResult) =>
  result.findings
    .filter((f) => f.checkId === 'AGENT-CRED-001' && f.passed === false)
    .map((f) => [f.file, f.severity]);

/** The rows that say AGENT-CRED-001 was set aside, from both records. */
const rows = (result: ScanResult) =>
  [...(result.outOfScope ?? []), ...(result.suppressed ?? [])].filter((r) => r.checkId === 'AGENT-CRED-001');

/** Each ignore entry, and the AGENT-CRED-001 findings the result says it set aside. */
const entries = (result: ScanResult) =>
  (result.hmaignore?.rules ?? []).map((r) => ({
    line: r.line,
    rule: r.rule,
    channel: r.channel,
    setAside: (r.excluded ?? []).filter((e) => e.checkId === 'AGENT-CRED-001'),
  }));

describe('the root probe', () => {
  it('does not open soul.md when asked for SOUL.md, on every host', async () => {
    const dir = project('soul.md');

    await expect(fsp.access(path.join(dir, 'SOUL.md'))).rejects.toMatchObject({ code: 'ENOENT' });
    await expect(fsp.access(path.join(dir, 'soul.md'))).resolves.toBeUndefined();
  });
});

describe('no ignore file', () => {
  it.each(NAMES)('a root %s is reported under its own name at medium severity', async (onDisk) => {
    const result = await scan(project(onDisk));

    expect(reported(result)).toEqual([[onDisk, 'medium']]);
    expect(rows(result)).toEqual([]);
    expect(result.hmaignore).toBeUndefined();
  });
});

describe('an entry in the spelling on disk', () => {
  it.each(NAMES)('whole-path entry %s: the result names the finding, the count and the entry', async (onDisk) => {
    const result = await scan(project(onDisk, `${onDisk}\n`));

    expect(reported(result)).toEqual([]);
    expect(rows(result)).toEqual([{ ...ROW, suppressedBy: 'hmaignore-path' }]);
    expect(entries(result)).toEqual([
      {
        line: 1,
        rule: onDisk,
        channel: 'hmaignore-path',
        setAside: [{ checkId: 'AGENT-CRED-001', severity: 'medium', file: onDisk }],
      },
    ]);
  });

  it.each(NAMES)('%s:AGENT-CRED-001 entry: the result names the finding, the count and the entry', async (onDisk) => {
    const entry = `${onDisk}:AGENT-CRED-001 # reviewed`;
    const result = await scan(project(onDisk, `${entry}\n`));

    expect(reported(result)).toEqual([]);
    expect(rows(result)).toEqual([{ ...ROW, suppressedBy: 'hmaignore-path-check' }]);
    // The entry names one check, so its count is this finding and no other.
    expect(result.hmaignore).toEqual({
      file: '.hmaignore',
      rules: [
        {
          line: 1,
          rule: entry,
          channel: 'hmaignore-path-check',
          path: onDisk,
          checkId: 'AGENT-CRED-001',
          reason: 'reviewed',
          matched: 1,
          excluded: [{ checkId: 'AGENT-CRED-001', severity: 'medium', file: onDisk }],
        },
      ],
      errors: [],
    });
  });

  it.each(NAMES)('ignorePaths setting %s: the result names the finding, the count and the setting', async (onDisk) => {
    const result = await scan(project(onDisk), { ignorePaths: [onDisk] });

    expect(reported(result)).toEqual([]);
    expect(rows(result)).toEqual([{ ...ROW, suppressedBy: 'ignorePaths' }]);
  });
});

describe('an entry in another spelling than the one on disk', () => {
  // Recorded from the scanner as it is today:
  // the entry is compared with the name on disk letter for letter, so it sets
  // nothing aside, and the result lists it with no match.
  it.each(NAMES)('%s on disk, whole-path entry %s: the finding is reported and the entry set nothing aside', async (onDisk, usual) => {
    const result = await scan(project(onDisk, `${usual}\n`));

    expect(reported(result)).toEqual([[onDisk, 'medium']]);
    expect(rows(result)).toEqual([]);
    expect(entries(result)).toEqual([{ line: 1, rule: usual, channel: 'hmaignore-path', setAside: [] }]);
  });

  it.each(NAMES)('%s on disk, entry %s:AGENT-CRED-001: the finding is reported and the entry matched nothing', async (onDisk, usual) => {
    const entry = `${usual}:AGENT-CRED-001 # reviewed`;
    const result = await scan(project(onDisk, `${entry}\n`));

    expect(reported(result)).toEqual([[onDisk, 'medium']]);
    expect(rows(result)).toEqual([]);
    expect(result.hmaignore).toEqual({
      file: '.hmaignore',
      rules: [
        {
          line: 1,
          rule: entry,
          channel: 'hmaignore-path-check',
          path: usual,
          checkId: 'AGENT-CRED-001',
          reason: 'reviewed',
          matched: 0,
        },
      ],
      errors: [],
    });
  });

  it.each(NAMES)('%s on disk, ignorePaths setting %s: the finding is reported', async (onDisk, usual) => {
    const result = await scan(project(onDisk), { ignorePaths: [usual] });

    expect(reported(result)).toEqual([[onDisk, 'medium']]);
    expect(rows(result)).toEqual([]);
  });
});

describe('an ignore file the scan was told not to read', () => {
  it.each(NAMES)('%s: entries in both spellings and a check entry set nothing aside', async (onDisk, usual) => {
    const shipped = [
      onDisk,
      usual,
      `${onDisk}:AGENT-CRED-001 # reviewed`,
      '!AGENT-CRED-001',
      '',
    ].join('\n');
    const result = await scan(project(onDisk, shipped), { readHmaIgnore: false });

    expect(reported(result)).toEqual([[onDisk, 'medium']]);
    expect(rows(result)).toEqual([]);
    expect(result.outOfScope ?? []).toEqual([]);
    expect(result.suppressed ?? []).toEqual([]);
    expect(result.hmaignore).toBeUndefined();
  });
});
