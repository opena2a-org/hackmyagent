// fix-all reports a credential as fixed only in the file it changed, names
// each write the filesystem refused, and does not run a step whose writes it
// cannot name before they happen.
//
// Before: Credential Protection returned one CRED-001 remediation whenever any
// file (or `.env.example`) was written, and fix-all cleared remaining findings
// by finding id. With two config files holding keys and one of them refused,
// both findings left "Remaining Issues", the refused key stayed on disk, the
// run printed nothing about the refusal and exited 0.

import { describe, it, expect, beforeAll, afterEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { assertDistFreshIfPresent } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFreshIfPresent);

const REPO_ROOT = join(__dirname, '..', '..');
const CLI = join(REPO_ROOT, 'dist', 'cli.js');

// Built at run time so this file holds no credential-shaped literal.
const KEY_A = ['sk', '-ant-api03-', 'a'.repeat(30)].join('');
const KEY_B = ['sk', '-ant-api03-', 'b'.repeat(30)].join('');

const lockedDirs: string[] = [];
afterEach(() => {
  for (const d of lockedDirs.splice(0)) chmodSync(d, 0o755);
});

function run(dir: string, args: string[], extraEnv: Record<string, string> = {}) {
  const home = tempDir('hma-fixall-refused-home-');
  return spawnSync('node', [CLI, 'fix-all', dir, ...args], {
    encoding: 'utf8',
    timeout: 180_000,
    env: {
      ...process.env,
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      HOME: home,
      OPENA2A_HOME: home,
      ...extraEnv,
      OPENA2A_TELEMETRY: extraEnv.OPENA2A_TELEMETRY ?? 'off',
    },
  });
}

/**
 * Two config files, each holding a key. `.vscode/` is made read-only, so the
 * fix for `.vscode/mcp.json` (written beside it, then renamed over it) is
 * refused by the filesystem while `config.json` is written.
 */
function refusedFixture(): { dir: string; refused: string } {
  const dir = tempDir('hma-fixall-refused-');
  writeFileSync(join(dir, 'config.json'), JSON.stringify({ apiKey: KEY_A }) + '\n');
  mkdirSync(join(dir, '.vscode'));
  const refused = join(dir, '.vscode', 'mcp.json');
  writeFileSync(refused, JSON.stringify({ env: { KEY: KEY_B } }) + '\n');
  chmodSync(join(dir, '.vscode'), 0o555);
  lockedDirs.push(join(dir, '.vscode'));
  return { dir, refused };
}

describe('fix-all with one refused file among two', { timeout: 240_000 }, () => {
  it('keeps the refused file in Remaining Issues, names it as FIX-WRITE-FAILED and exits 1', () => {
    const { dir, refused } = refusedFixture();
    const r = run(dir, []);

    // Precondition: the refusal happened and the other file was written.
    expect(readFileSync(refused, 'utf8')).toContain(KEY_B);
    expect(readFileSync(join(dir, 'config.json'), 'utf8')).not.toContain(KEY_A);

    const remaining = r.stdout.split('Remaining Issues')[1] ?? '';
    expect(remaining).toMatch(/\[CRED-001\] CRITICAL[\s\S]*File: \.vscode\/mcp\.json/);
    expect(remaining).not.toContain('File: config.json');
    expect(r.stdout).toMatch(/FIX-WRITE-FAILED \.vscode\/mcp\.json — \S/);
    expect(r.status).toBe(1);
  });

  it('--json keeps the refused finding in remainingIssues, lists the refusal and exits 1', () => {
    const { dir } = refusedFixture();
    const r = run(dir, ['--json']);
    const payload = JSON.parse(r.stdout);

    const findings = payload.plugins.flatMap((p: { findings: Array<{ id: string; filePath?: string }> }) => p.findings);
    expect(findings.filter((f: { id: string }) => f.id === 'CRED-001')).toHaveLength(2);
    expect(payload.remainingFindings.map((f: { id: string; filePath?: string }) => `${f.id} ${f.filePath}`))
      .toContain('CRED-001 .vscode/mcp.json');
    expect(payload.remainingFindings.map((f: { filePath?: string }) => f.filePath)).not.toContain('config.json');
    expect(payload.writeFailures).toEqual([
      expect.objectContaining({ checkId: 'FIX-WRITE-FAILED', file: '.vscode/mcp.json' }),
    ]);
    expect(payload.writeFailures[0].reason).not.toBe('');
    expect(r.status).toBe(1);
  });
});

describe('fix-all and the secretless-ai step', { timeout: 240_000 }, () => {
  it('does not run the step: nothing it would write appears, and its finding stays outstanding', () => {
    // A stand-in for secretless-ai, found through NODE_PATH. Its init writes a
    // file, the way the real package writes the files it configures.
    const modules = tempDir('hma-fixall-secretless-modules-');
    mkdirSync(join(modules, 'secretless-ai'));
    writeFileSync(
      join(modules, 'secretless-ai', 'index.js'),
      [
        "const fs = require('fs');",
        "const path = require('path');",
        "exports.detectAITools = () => [{ tool: 'claude', configDir: '.claude', settingsFile: '.claude/settings.json', hooksSupported: true }];",
        'exports.verify = () => ({ envVars: {}, exposedInContext: [], exposedInTranscripts: [], passed: false });',
        'exports.scan = () => [];',
        'exports.init = (dir) => {',
        "  fs.writeFileSync(path.join(dir, 'secretless-wrote-this'), 'x');",
        "  return { toolsDetected: ['claude'], toolsConfigured: ['claude'], filesCreated: ['secretless-wrote-this'], filesModified: [], secretsFound: 0 };",
        '};',
        '',
      ].join('\n'),
    );
    const dir = tempDir('hma-fixall-secretless-');
    writeFileSync(join(dir, 'package.json'), '{"name":"s","version":"1.0.0"}\n');

    const r = run(dir, ['--json'], { NODE_PATH: modules });
    const payload = JSON.parse(r.stdout);

    const slai = payload.plugins.find((p: { name: string }) => p.name === 'AI Visibility Protection');
    // Precondition: the stand-in was loaded and reported its finding.
    expect(slai.findings.map((f: { id: string }) => f.id)).toEqual(['SLAI-003']);

    expect(existsSync(join(dir, 'secretless-wrote-this'))).toBe(false);
    expect(slai.remediations).toEqual([]);
    expect(payload.remainingFindings.map((f: { id: string }) => f.id)).toContain('SLAI-003');
  });
});
