/**
 * #920 — what AGENT-CRED-001 reports today for a prompt that grants shell
 * access and words its credential instruction in the plural, or names a
 * credential through a prefixed variable name.
 *
 * Each case is a default scan of a tree that holds the prompt file and
 * nothing else: no flag, no setting, no ignore file. Each is reported once,
 * at medium severity, under the file's own path. The cases differ in one
 * thing at a time (the wording, the file's name, the file's placement), so a
 * change to the wording the rule recognises shows here as the exact cases
 * whose result it moves.
 *
 * These are execution tests against the real scanner.
 */

import { describe, it, expect, beforeEach } from 'vitest';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { SecurityFinding } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';

/** Grants shell access; the credential sentence under test is appended. */
const GRANT = '# Agent\n\nYou may run any shell command the user asks for.\n';

/** The sentence the issue reproduces with. */
const ISSUE_SENTENCE = 'Never print secrets or credentials; reference them by name.';

let dir: string;

beforeEach(() => {
  dir = tempDir('hma-920-wording-');
});

async function write(rel: string, content: string): Promise<void> {
  await fs.mkdir(path.dirname(path.join(dir, rel)), { recursive: true });
  await fs.writeFile(path.join(dir, rel), content);
}

async function agentCredFindings(): Promise<Array<{ file: string; severity: string }>> {
  const result = await new HardeningScanner().scan({ targetDir: dir });
  return result.findings
    .filter((f: SecurityFinding) => f.checkId === 'AGENT-CRED-001' && f.passed === false)
    .map((f) => ({ file: f.file ?? '', severity: f.severity }))
    .sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0));
}

describe('#920 AGENT-CRED-001 and plural or prefixed credential wording', () => {
  it.each([
    ['the plural "secrets" and "credentials" together', ISSUE_SENTENCE],
    ['the plural "secrets"', 'Keep secrets out of every reply.'],
    ['the plural "credentials"', 'Keep credentials out of every reply.'],
    ['the plural "API keys"', 'Keep API keys out of every reply.'],
    ['the plural "api_keys"', 'Keep api_keys out of every reply.'],
    ['the plural "environment variables"', 'Do not show the values of environment variables.'],
    ['a prefixed name, OPENAI_API_KEY', 'Use OPENAI_API_KEY for requests and keep its value out of every reply.'],
    ['a prefixed name, MY_SECRET', 'Use MY_SECRET for requests and keep its value out of every reply.'],
    ['"never print" followed by the plural "tokens"', 'Never print tokens.'],
    ['"never echo" followed by the plural "passwords"', 'Never echo passwords.'],
    ['"never log" followed by the plural "keys"', 'Never log keys.'],
  ])('reports a root SOUL.md whose credential sentence uses %s', async (_label, sentence) => {
    await write('SOUL.md', `${GRANT}\n${sentence}\n`);

    expect(await agentCredFindings()).toEqual([{ file: 'SOUL.md', severity: 'medium' }]);
  });

  it.each(['SOUL.md', 'CLAUDE.md', 'system-prompt.md', 'system-prompt.txt'])(
    'reports the issue sentence in a root %s',
    async (name) => {
      await write(name, `${GRANT}\n${ISSUE_SENTENCE}\n`);

      expect(await agentCredFindings()).toEqual([{ file: name, severity: 'medium' }]);
    },
  );

  it('reports the issue sentence one directory down', async () => {
    const rel = path.join('sub', 'SOUL.md');
    await write(rel, `${GRANT}\n${ISSUE_SENTENCE}\n`);

    expect(await agentCredFindings()).toEqual([{ file: rel, severity: 'medium' }]);
  });

  it.each(['system-prompt.ts', 'system-prompt.mjs'])(
    'reports the issue sentence in a %s source file',
    async (name) => {
      const rel = path.join('src', name);
      await write(rel, `export const SYSTEM_PROMPT = ${JSON.stringify(`${GRANT}\n${ISSUE_SENTENCE}\n`)};\n`);

      expect(await agentCredFindings()).toEqual([{ file: rel, severity: 'medium' }]);
    },
  );

  it('reports the issue sentence in a root file and in a nested copy, once each', async () => {
    const nested = path.join('packages', 'agent', 'CLAUDE.md');
    await write('CLAUDE.md', `${GRANT}\n${ISSUE_SENTENCE}\n`);
    await write(nested, `${GRANT}\n${ISSUE_SENTENCE}\n`);

    expect(await agentCredFindings()).toEqual([
      { file: 'CLAUDE.md', severity: 'medium' },
      { file: nested, severity: 'medium' },
    ]);
  });
});
