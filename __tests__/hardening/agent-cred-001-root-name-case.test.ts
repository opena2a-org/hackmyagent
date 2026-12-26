/**
 * #920 — AGENT-CRED-001 and a root prompt name in another case, on a file
 * system that tells `soul.md` from `SOUL.md`.
 *
 * The root probe asks for each of the four prompt names by its exact
 * spelling. Whether that opens `soul.md` is the file system's decision, so a
 * test that only writes `soul.md` exercises a different path on each host.
 * Here the probe is made to answer as a case-sensitive file system does on
 * every host: `access` rejects a path whose last part is not spelled that way
 * in its directory's listing. On a case-sensitive host that changes nothing.
 *
 * These are execution tests against the real scanner; only `access` is
 * narrowed, and every other file-system call is the real one.
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import * as fs from 'node:fs';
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

import { HardeningScanner } from '../../src/hardening/scanner';
import type { SecurityFinding } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';

/** Grants shell access and says nothing about protecting credentials. */
const PROMPT = '# Agent\n\nYou may run any shell command the user asks for.\n';
const PROMPT_TS = `export const SYSTEM_PROMPT = ${JSON.stringify(PROMPT)};\n`;

const sourceFiles = Array.from({ length: 20 }, (_, i) =>
  path.join(`s${String(i + 1).padStart(2, '0')}`, 'system-prompt.ts'),
);

let dir: string;

beforeEach(() => {
  dir = tempDir('hma-920-case-');
});

function write(rel: string, content: string): void {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  fs.writeFileSync(path.join(dir, rel), content);
}

async function scanAgentCred(): Promise<{ files: string[]; truncations: string[] }> {
  const result = await new HardeningScanner().scan({ targetDir: dir });
  return {
    files: result.findings
      .filter((f: SecurityFinding) => f.checkId === 'AGENT-CRED-001' && f.passed === false)
      .map((f) => f.file ?? '')
      .sort(),
    truncations: (result.coverage?.truncations ?? [])
      .filter((t) => t.prefixes.includes('AGENT-CRED'))
      .map((t) => t.reason),
  };
}

describe('#920 AGENT-CRED-001 root prompt names on a case-sensitive file system', () => {
  it.each(['soul.md', 'claude.md', 'System-Prompt.md', 'SYSTEM-PROMPT.TXT'])(
    'reads a root %s and reports it under its own name',
    async (name) => {
      write(name, PROMPT);

      expect(await scanAgentCred()).toEqual({ files: [name], truncations: [] });
    },
  );

  it('still reports a root SOUL.md as SOUL.md', async () => {
    write('SOUL.md', PROMPT);

    expect(await scanAgentCred()).toEqual({ files: ['SOUL.md'], truncations: [] });
  });

  it('reads a root soul.md beside 19 source files, all 20 under the cap', async () => {
    write('soul.md', PROMPT);
    for (const rel of sourceFiles.slice(0, 19)) write(rel, PROMPT_TS);

    expect(await scanAgentCred()).toEqual({
      files: ['soul.md', ...sourceFiles.slice(0, 19)].sort(),
      truncations: [],
    });
  });

  it('queues a root soul.md after the files the cap already admitted, and counts it', async () => {
    // 20 source files fill the cap, as they did before the root name was
    // matched in any case: each of them is still read, and the one file past
    // the cap is disclosed.
    write('soul.md', PROMPT);
    for (const rel of sourceFiles) write(rel, PROMPT_TS);

    expect(await scanAgentCred()).toEqual({
      files: [...sourceFiles].sort(),
      truncations: [
        'read at most 20 system-prompt files — 1 prompt file not read; scan each sub-directory separately to have it read',
      ],
    });
  });
});
