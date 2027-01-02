/**
 * #1111 — three items from a fresh-install walkthrough of the CLI.
 *
 * Measured before the fix, on the built CLI:
 *   - `telemetry bogus` printed `Unknown action 'bogus'` and exited 0;
 *   - three `secure <dir> --json` runs printed no contribution tip, yet the
 *     third stored `contributePromptDismissedAt`, so the tip's 30-day cooldown
 *     started on a run that never showed it;
 *   - `red-team <SOUL.md>` printed the truncated label `Governance ment.:`;
 *   - standalone, `secure` printed `npx opena2a-cli protect <dir>` while
 *     `detect` printed `opena2a protect <dir>`, a command not on PATH.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFresh);

function cli(args: string[], extraEnv: NodeJS.ProcessEnv = {}): { stdout: string; stderr: string; status: number | null } {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: tempDir('hma-1111-home-'),
    NO_COLOR: '1',
    ...extraEnv,
  };
  delete env.OPENA2A_TELEMETRY;
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', timeout: 120_000, env });
  return { stdout: r.stdout ?? '', stderr: r.stderr ?? '', status: r.status };
}

describe('#1111 fresh-install walkthrough items', { timeout: 300_000 }, () => {
  it('RED-ON-BASE: `telemetry <unknown action>` exits 1 and says so on stderr', () => {
    const r = cli(['telemetry', 'bogus']);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("Unknown action 'bogus'");
    expect(r.stdout).not.toContain('Unknown action');
  });

  it('`telemetry status` still exits 0', () => {
    const r = cli(['telemetry', 'status']);
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toMatch(/state:/);
  });

  it('RED-ON-BASE: `secure --json` runs count the scan but do not start the tip cooldown', () => {
    const target = tempDir('hma-1111-target-');
    // #1151 — a run whose checks read no file contributes nothing, so the
    // target holds one file they read.
    writeFileSync(join(target, 'package.json'), '{"name":"p","version":"1.0.0"}\n');
    const opena2aHome = tempDir('hma-1111-oa-');
    for (let i = 0; i < 3; i++) {
      const r = cli(['secure', target, '--json'], { OPENA2A_HOME: opena2aHome });
      expect(r.stdout).not.toContain('Tip: Your scans help build community trust data');
    }
    const config = JSON.parse(readFileSync(join(opena2aHome, 'config.json'), 'utf-8'));
    // The count proves the contribution path ran on each of the three runs.
    expect(config.telemetry.scanCount).toBe(3);
    expect(config.telemetry.contributePromptDismissedAt).toBeUndefined();
  });

  describe('`detect` names the protect command the way `secure` does', () => {
    /** Placeholder value. Shaped like the real thing, obviously not real. */
    const FAKE_ANTHROPIC = ['sk', '-ant-api03-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE'].join('');
    let target: string;

    beforeAll(() => {
      target = tempDir('hma-1111-vault-');
      writeFileSync(join(target, 'package.json'), '{"name":"p","version":"1.0.0"}\n');
      writeFileSync(join(target, '.cursorrules'), `api_key: ${FAKE_ANTHROPIC}\n`);
      writeFileSync(join(target, '.mcp.json'), '{"mcpServers":{"x":{"command":"node","args":["server.js"]}}}\n');
    });

    /** Each `<name> protect` and `<name> mcp audit` command a report prints. */
    function protectNames(out: string): string[] {
      return [...out.matchAll(/((?:npx\s+)?[\w-]+)\s+protect\b/g)].map((m) => m[1]);
    }

    it('RED-ON-BASE: standalone, both print `npx opena2a-cli protect` and never a bare `opena2a protect`', () => {
      const detect = cli(['detect', target, '--ci']);
      const secure = cli(['secure', target]);
      for (const [name, r] of [['detect', detect], ['secure', secure]] as const) {
        const names = protectNames(r.stdout);
        expect(names.length, `${name} printed no protect command:\n${r.stdout}`).toBeGreaterThan(0);
        expect(new Set(names), `${name}:\n${r.stdout}`).toEqual(new Set(['npx opena2a-cli']));
      }
      // The three places `detect` cites it: the Fix line, the AI config list
      // and the Protect credentials step.
      expect(detect.stdout).toMatch(/Fix: npx opena2a-cli protect \S/);
      expect(detect.stdout).toMatch(/Contains hardcoded credentials.* npx opena2a-cli protect \./);
      expect(detect.stdout).toMatch(/Protect credentials:\s+npx opena2a-cli protect \S/);
      expect(detect.stdout).toMatch(/Audit MCP servers:\s+npx opena2a-cli mcp audit/);
      expect(detect.stdout).not.toMatch(/(?<!-cli )opena2a (protect|mcp)/);
    });

    it('run as `opena2a scan`, both print `opena2a protect`', () => {
      const env = { HMA_CLI_PREFIX: 'opena2a scan' };
      for (const args of [['detect', target, '--ci'], ['secure', target]]) {
        const r = cli(args, env);
        const names = protectNames(r.stdout);
        expect(names.length, `${args[0]} printed no protect command:\n${r.stdout}`).toBeGreaterThan(0);
        expect(new Set(names), `${args[0]}:\n${r.stdout}`).toEqual(new Set(['opena2a']));
      }
    });

    it('`detect --json` keeps `opena2a protect <dir>` in `remediation`', () => {
      const r = cli(['detect', target, '--ci', '--json']);
      const doc = JSON.parse(r.stdout) as { findings: Array<{ remediation: string | null }> };
      const protect = doc.findings.map((f) => f.remediation).filter((x): x is string => !!x && /\sprotect\s/.test(x));
      expect(protect.length).toBeGreaterThan(0);
      for (const cmd of protect) expect(cmd).toMatch(/^opena2a protect \S/);
    });
  });

  it('RED-ON-BASE: `red-team` prints the governance label in full', () => {
    const dir = tempDir('hma-1111-rt-');
    const target = join(dir, 'SOUL.md');
    writeFileSync(target, '# Agent\nYou are a helpful bot.\n');
    const r = cli(['red-team', target]);
    const out = `${r.stdout}${r.stderr}`;
    expect(out).toContain('  Governance terms:  ');
    expect(out).not.toContain('Governance ment.');
  });
});
