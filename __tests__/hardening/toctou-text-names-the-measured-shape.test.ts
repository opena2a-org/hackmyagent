// TOCTOU-001 matches two shapes: a check of a path (existsSync, accessSync,
// stat) followed by an exec or import of the same variable, and a checksum or
// signature verification followed by an exec. The finding's texts name the
// shape that matched (#1291). What is reported, its severity and its line are
// the same for both.
import { describe, it, expect } from 'vitest';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { CHECK_DEFINITIONS } from '../../src/hardening/check-definitions';
import { tempDir } from '../helpers/temp-dir';

const VERIFICATION = /checksum|signature|verified|verify and load|verify-then-use/i;

async function toctouFinding(lines: string[]) {
  const dir = tempDir('hma-toctou-text-');
  await fs.mkdir(path.join(dir, 'src'));
  await fs.writeFile(
    path.join(dir, 'package.json'),
    JSON.stringify({ name: 'fixture', version: '0.0.0', type: 'module' }),
  );
  await fs.writeFile(path.join(dir, 'src', 'run.mjs'), lines.join('\n') + '\n');
  const result = await new HardeningScanner().scan({ targetDir: dir });
  const found = result.findings.filter((f) => f.checkId === 'TOCTOU-001' && !f.passed);
  expect(found).toHaveLength(1);
  expect(found[0].severity).toBe('high');
  expect(found[0].file).toBe(path.join('src', 'run.mjs'));
  return found[0];
}

const textsOf = (f: { description: string; message: string; fix?: string; guidance?: string }) =>
  [f.description, f.message, f.fix, f.guidance].join('\n');

describe('TOCTOU-001 texts name the shape that matched', () => {
  it('an existence check of a constant path, then a spawn, stays high and is described as that', async () => {
    const f = await toctouFinding([
      "import { spawn } from 'node:child_process';",
      "import fs from 'node:fs';",
      "const TOOL = '/usr/bin/true';",
      'export function run() {',
      "  if (!fs.existsSync(TOOL)) return { status: 'not run' };",
      '  return spawn(TOOL, []);',
      '}',
    ]);
    expect(f.line).toBe(5);
    expect(textsOf(f)).not.toMatch(VERIFICATION);
    expect(f.description).toContain('is checked (existsSync, accessSync or fs.access)');
    expect(f.description).toContain('the same variable is then executed or imported');
    expect(f.message).toBe(
      `TOCTOU risk: path checked, then executed or imported in a separate operation in ${path.join('src', 'run.mjs')}`,
    );
    expect(f.fix).toContain('writable only by trusted users');
    expect(f.fix).toContain('Run or import it directly');
    expect(f.guidance).toContain('does not verify what the file contains');
  }, 120_000);

  it('a stat check, then an exec, is described as a stat check', async () => {
    const f = await toctouFinding([
      "import { execFileSync } from 'node:child_process';",
      "import fs from 'node:fs';",
      'export function run(tool) {',
      '  if (fs.statSync(tool).size === 0) return;',
      '  execFileSync(tool, []);',
      '}',
    ]);
    expect(textsOf(f)).not.toMatch(VERIFICATION);
    expect(f.description).toContain('is checked (stat or lstat)');
  }, 120_000);

  it('a checksum verification, then an exec, keeps the verification texts', async () => {
    const f = await toctouFinding([
      "import { execFile } from 'node:child_process';",
      "import { verifyChecksum } from './checksum.mjs';",
      'export function run(filePath, expected) {',
      '  verifyChecksum(filePath, expected);',
      '  execFile(filePath, []);',
      '}',
    ]);
    expect(f.line).toBe(4);
    expect(f.description).toMatch(/^File is verified \(checksum\/signature\) and then used/);
    expect(f.message).toContain('verify-then-use without atomic operation');
    expect(f.fix).toMatch(/^Use atomic file operations: verify and load/);
    expect(f.description).not.toContain('existsSync');
  }, 120_000);

  it('a file with both shapes gives both texts in its one finding', async () => {
    const f = await toctouFinding([
      "import { execFile } from 'node:child_process';",
      "import fs from 'node:fs';",
      "import { verifyChecksum } from './checksum.mjs';",
      'export function run(filePath, expected) {',
      '  if (!fs.existsSync(filePath)) return;',
      '  verifyChecksum(filePath, expected);',
      '  execFile(filePath, []);',
      '}',
    ]);
    expect(f.line).toBe(5);
    expect(f.description).toContain('is checked (existsSync, accessSync or fs.access)');
    expect(f.description).toContain('File is verified (checksum/signature)');
    expect(f.fix).toContain('Run or import it directly');
    expect(f.fix).toContain('verify and load in a single locked operation');
  }, 120_000);

  it('the check definition covers both shapes', () => {
    const def = CHECK_DEFINITIONS['TOCTOU-001'];
    expect(def.description).toContain('existence, access or stat check');
    expect(def.description).toContain('checksum or signature verification');
    expect(def.fix).toContain('run or import the file directly');
    expect(def.fix).toContain('verify and load in a single locked operation');
  });
});
