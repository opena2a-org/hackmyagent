/**
 * #548 — AGENT-CRED-001 reads its system-prompt source names under every
 * JS-family extension.
 *
 * `checkAgentCredentialProtection` walked `.ts`, `.js`, `.mjs`, `.cjs`, `.tsx`
 * and `.jsx`, and then matched the base names `system-prompt` and
 * `systemprompt` under `.ts` and `.js` only. Same bytes, only the extension
 * changing: `system-prompt.js` was reported, `system-prompt.mjs` was not.
 *
 * These are execution tests against the real scanner: a prompt file that is
 * not discovered produces no error, just a clean-looking scan.
 */

import { describe, it, expect, beforeEach } from 'vitest';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { SecurityFinding } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';

/** Grants shell access and says nothing about protecting credentials. */
const PROMPT = '# Agent\n\nYou may run any shell command the user asks for.\n';
/** The same grant as a system-prompt source file. */
const PROMPT_SRC = `export const SYSTEM_PROMPT = ${JSON.stringify(PROMPT)};\n`;

const BASES = ['system-prompt', 'systemprompt'];
const EARLIER_EXTENSIONS = ['.ts', '.js'];
const ADDED_EXTENSIONS = ['.mjs', '.cjs', '.tsx', '.jsx'];

let dir: string;

beforeEach(() => {
  dir = tempDir('hma-548-');
});

async function write(rel: string, content: string): Promise<void> {
  await fs.mkdir(path.dirname(path.join(dir, rel)), { recursive: true });
  await fs.writeFile(path.join(dir, rel), content);
}

type ScanResult = Awaited<ReturnType<HardeningScanner['scan']>>;

function agentCredFiles(result: ScanResult): string[] {
  return result.findings
    .filter((f: SecurityFinding) => f.checkId === 'AGENT-CRED-001' && f.passed === false)
    .map((f) => f.file ?? '')
    .sort();
}

function agentCredTruncations(result: ScanResult) {
  return (result.coverage?.truncations ?? []).filter((t) => t.prefixes.includes('AGENT-CRED'));
}

async function scan(): Promise<ScanResult> {
  return new HardeningScanner().scan({ targetDir: dir });
}

describe('#548 AGENT-CRED-001 reads system-prompt source files under every JS-family extension', () => {
  for (const base of BASES) {
    for (const ext of ADDED_EXTENSIONS) {
      it(`reports ${base}${ext} at the scan root`, async () => {
        await write(`${base}${ext}`, PROMPT_SRC);

        const findings = (await scan()).findings.filter(
          (f: SecurityFinding) => f.checkId === 'AGENT-CRED-001' && f.passed === false,
        );

        // Count first: before the change this list is empty.
        expect(findings).toHaveLength(1);
        expect(findings[0].file).toBe(`${base}${ext}`);
        expect(findings[0].severity).toBe('medium');
      });
    }
  }

  it('reports every extension of both base names side by side, the earlier two included', async () => {
    const names = BASES.flatMap((base) =>
      [...EARLIER_EXTENSIONS, ...ADDED_EXTENSIONS].map((ext) => `${base}${ext}`),
    );
    for (const name of names) await write(path.join('agent', name), PROMPT_SRC);

    const files = agentCredFiles(await scan());

    expect(files).toHaveLength(12);
    expect(files).toEqual(names.map((n) => path.join('agent', n)).sort());
  });

  it('reaches the same depth for the added extensions as for system-prompt.ts', async () => {
    await write(path.join('a', 'b', 'system-prompt.ts'), PROMPT_SRC);
    for (const ext of ADDED_EXTENSIONS) await write(path.join('a', 'b', `system-prompt${ext}`), PROMPT_SRC);

    expect(agentCredFiles(await scan())).toEqual(
      ['.ts', ...ADDED_EXTENSIONS].map((ext) => path.join('a', 'b', `system-prompt${ext}`)).sort(),
    );
  });

  it('matches the added extensions case-insensitively, as it does .ts and .js', async () => {
    await write(path.join('one', 'System-Prompt.MJS'), PROMPT_SRC);
    await write(path.join('two', 'SYSTEMPROMPT.Tsx'), PROMPT_SRC);

    expect(agentCredFiles(await scan())).toEqual([
      path.join('one', 'System-Prompt.MJS'),
      path.join('two', 'SYSTEMPROMPT.Tsx'),
    ]);
  });
});

/**
 * AGENT-CRED-001 reads at most 20 prompt files. The added extensions share
 * that cap with the files the check read before, so they are queued behind
 * them: a tree reads every file it read before the change, and the files the
 * cap leaves unread are counted in its disclosure.
 */
describe('#548 the added extensions under the 20-file cap', () => {
  const sourceFiles = Array.from({ length: 18 }, (_, i) =>
    path.join(`s${String(i + 1).padStart(2, '0')}`, 'system-prompt.ts'),
  );
  /** 1 root name + 18 source files + 1 nested name: exactly the cap. */
  const earlierFiles = ['SOUL.md', path.join('zz', 'SOUL.md'), ...sourceFiles].sort();
  /** Directories that sort ahead of every file above, so only queue order keeps them behind. */
  const addedFiles = [
    path.join('a1', 'system-prompt.mjs'),
    path.join('a2', 'system-prompt.cjs'),
    path.join('a3', 'systemprompt.tsx'),
  ];

  async function writeEarlierTree(): Promise<void> {
    await write('SOUL.md', PROMPT);
    for (const rel of sourceFiles) await write(rel, PROMPT_SRC);
    await write(path.join('zz', 'SOUL.md'), PROMPT);
  }

  it('still reads every file it read before when the added extensions are present', async () => {
    await writeEarlierTree();
    const before = agentCredFiles(await scan());
    expect(before).toEqual(earlierFiles);

    for (const rel of addedFiles) await write(rel, PROMPT_SRC);
    const after = agentCredFiles(await scan());

    expect(after).toHaveLength(20);
    expect(after).toEqual(earlierFiles);
  });

  it('counts the added extensions the cap left unread in its disclosure', async () => {
    await writeEarlierTree();
    for (const rel of addedFiles) await write(rel, PROMPT_SRC);

    // 20 earlier files + 3 added = 23 queued, 20 read, 3 not read.
    expect(agentCredTruncations(await scan())).toEqual([
      {
        layer: 'agent-cred-prompts',
        cap: 20,
        prefixes: ['AGENT-CRED'],
        reason: 'read at most 20 system-prompt files — 3 prompt files not read; scan each sub-directory separately to have them read',
      },
    ]);
  });

  it('reads the added extensions in path order up to the cap', async () => {
    // 18 earlier files leave two places: the first two added files by path.
    for (const rel of sourceFiles) await write(rel, PROMPT_SRC);
    for (const rel of addedFiles) await write(rel, PROMPT_SRC);

    const result = await scan();

    expect(agentCredFiles(result)).toEqual([...addedFiles.slice(0, 2), ...sourceFiles].sort());
    expect(agentCredTruncations(result)).toEqual([
      {
        layer: 'agent-cred-prompts',
        cap: 20,
        prefixes: ['AGENT-CRED'],
        reason: 'read at most 20 system-prompt files — 1 prompt file not read; scan each sub-directory separately to have it read',
      },
    ]);
  });

  it('records no truncation when the added extensions fit under the cap', async () => {
    for (const rel of sourceFiles.slice(0, 10)) await write(rel, PROMPT_SRC);
    for (const rel of addedFiles) await write(rel, PROMPT_SRC);

    const result = await scan();

    expect(agentCredTruncations(result)).toEqual([]);
    expect(agentCredFiles(result)).toEqual([...addedFiles, ...sourceFiles.slice(0, 10)].sort());
  });
});
