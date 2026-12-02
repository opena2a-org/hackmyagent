/**
 * opena2a issue #289: `opena2a skill create` pins SKILL.md with a multi-line
 * `<!-- opena2a-guard` block carrying `pinned_hash:`. `secure --fix` did not
 * read that block, so it could add a second one and leave the first pin
 * stale. SKILL-019 now reads the block and hashes the file the way opena2a's
 * guard-signing.ts does (first block removed, trailing whitespace trimmed),
 * so a freshly pinned file is left as it is, and a stale one is re-pinned in
 * place with one block that still verifies.
 */
import { describe, it, expect } from 'vitest';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { parseGuardPin, guardPinHash, stripGuardPin } from '../../src/hardening/guard-pin';
import { tempDir } from '../helpers/temp-dir';

const BODY =
  '---\nname: demo\nversion: 1.0.0\ndescription: Summarize a file the user names.\n' +
  'capabilities:\n  - filesystem:read\n---\n\n# Demo\n\nSummarize a file the user names.\n';

/** The verifier as guard-signing.ts writes it: block removed, trailing whitespace trimmed. */
function referenceHash(content: string): string {
  const stripped = content.replace(/<!-- opena2a-guard\n[\s\S]*?-->/, '').trimEnd();
  return 'sha256:' + createHash('sha256').update(stripped, 'utf-8').digest('hex');
}

/** A SKILL.md laid out as `opena2a skill create` pins it. */
function pinned(body: string): string {
  const block = [
    '<!-- opena2a-guard',
    `pinned_hash: ${referenceHash(body)}`,
    'pinned_at: 2026-11-01T00:00:00.000Z',
    'pinned_by: opena2a-cli',
    '-->',
  ].join('\n');
  return body.trimEnd() + '\n\n' + block + '\n';
}

function guardBlockCount(content: string): number {
  return content.split('<!-- opena2a-guard').length - 1;
}

async function skillFixture(content: string): Promise<{ dir: string; file: string }> {
  const dir = tempDir('hma-guard-pin-');
  await mkdir(path.join(dir, 'skills', 'demo'), { recursive: true });
  const file = path.join(dir, 'skills', 'demo', 'SKILL.md');
  await writeFile(file, content);
  return { dir, file };
}

describe('opena2a-guard pinned_hash block (opena2a #289)', () => {
  it('hashes the file the way guard-signing.ts does', () => {
    const content = pinned(BODY);
    expect(stripGuardPin(content)).toBe(BODY.trimEnd());
    expect(guardPinHash(content)).toBe(referenceHash(content));
    expect(parseGuardPin(content)?.pinnedHash).toBe(referenceHash(BODY));
  });

  it('secure --fix leaves a freshly pinned SKILL.md byte for byte and reports no SKILL-019', async () => {
    const original = pinned(BODY);
    const { dir, file } = await skillFixture(original);
    const result = await new HardeningScanner().scan({ targetDir: dir, autoFix: true });
    const after = await readFile(file, 'utf-8');
    expect(after).toBe(original);
    expect(guardBlockCount(after)).toBe(1);
    expect(result.findings.filter((f) => f.checkId === 'SKILL-019')).toEqual([]);
  });

  it('reports an edited pinned file as SKILL-019 with both hashes, without --fix', async () => {
    const original = pinned(BODY);
    const edited = original.replace('Summarize a file the user names.\n\n<!--', 'Summarize a file.\n\n<!--');
    expect(edited).not.toBe(original);
    const { dir, file } = await skillFixture(edited);
    const result = await new HardeningScanner().scan({ targetDir: dir, autoFix: false });
    const stale = result.findings.filter((f) => f.checkId === 'SKILL-019');
    expect(stale).toHaveLength(1);
    expect(stale[0].passed).toBe(false);
    expect(stale[0].severity).toBe('medium');
    expect(stale[0].file).toBe(path.join('skills', 'demo', 'SKILL.md'));
    expect(stale[0].message).toContain(referenceHash(BODY));
    expect(stale[0].message).toContain(referenceHash(edited));
    expect(await readFile(file, 'utf-8')).toBe(edited);
  });

  it('secure --fix re-pins an edited file in place: one block, and the pin verifies', async () => {
    const edited = pinned(BODY).replace('# Demo', '# Demo skill');
    const { dir, file } = await skillFixture(edited);
    const result = await new HardeningScanner().scan({ targetDir: dir, autoFix: true });
    const after = await readFile(file, 'utf-8');

    expect(guardBlockCount(after)).toBe(1);
    const pin = parseGuardPin(after);
    expect(pin?.pinnedHash).toBe(referenceHash(after));
    // Only the block changed: the content it covers is the edited content.
    expect(stripGuardPin(after)).toBe(stripGuardPin(edited));
    expect(after).toContain('pinned_by: opena2a-cli');
    expect(after).not.toContain('pinned_at: 2026-11-01T00:00:00.000Z');

    const stale = result.findings.filter((f) => f.checkId === 'SKILL-019');
    expect(stale).toHaveLength(1);
    expect(stale[0].fixed).toBe(true);

    const rescan = await new HardeningScanner().scan({ targetDir: dir, autoFix: false });
    expect(rescan.findings.filter((f) => f.checkId === 'SKILL-019')).toEqual([]);
  });

  it('a second secure --fix after skill create adds nothing', async () => {
    const original = pinned(BODY);
    const { dir, file } = await skillFixture(original);
    await new HardeningScanner().scan({ targetDir: dir, autoFix: true });
    await new HardeningScanner().scan({ targetDir: dir, autoFix: true });
    const after = await readFile(file, 'utf-8');
    expect(after).toBe(original);
    expect(guardBlockCount(after)).toBe(1);
  });

  it('a pin is not a signature: SKILL-001 still reports the pinned file as unsigned', async () => {
    const { dir } = await skillFixture(pinned(BODY));
    const result = await new HardeningScanner().scan({ targetDir: dir, autoFix: false });
    const skill001 = result.findings.filter((f) => f.checkId === 'SKILL-001');
    expect(skill001).toHaveLength(1);
    expect(skill001[0].passed).toBe(false);
    expect(skill001[0].severity).toBe('medium');
  });
});
