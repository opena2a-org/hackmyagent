/**
 * The withheld-link retarget line cites the command that withheld the link.
 *
 * `scan-soul` and `secure` both refuse a governance link that resolves outside
 * the scanned tree and print the same disclosure block. Its last line tells the
 * reader how to scan the file anyway. Run from `scan-soul`, that line cites
 * `scan-soul <outside dir>`: pasting a `secure` command would run a different
 * scan from the one the reader asked for. `secure` keeps citing `secure`.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import path from 'node:path';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import {
  retargetInstruction,
  withheldLinkLines,
  withheldLinkRecords,
} from '../../src/hardening/withheld-links';

const SPAWN_TIMEOUT = 300_000;
const TEST_TIMEOUT = 600_000;
const ANSI = new RegExp(String.fromCharCode(0x1b) + '\\[[0-9;]*m', 'g');

function runCli(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const env: NodeJS.ProcessEnv = { ...process.env, NO_COLOR: '1', HOME: tempDir('hma-retarget-home-') };
  delete env.ANTHROPIC_API_KEY;
  const r = spawnSync(process.execPath, [BUILT_CLI, ...args], {
    encoding: 'utf8', env, timeout: SPAWN_TIMEOUT, maxBuffer: 64 * 1024 * 1024,
  });
  return { status: r.status, stdout: String(r.stdout ?? ''), stderr: String(r.stderr ?? '') };
}

describe('retargetInstruction names the command', () => {
  it('cites secure by default, as the secure report always has', () => {
    expect(retargetInstruction('/srv/shared/SOUL.md', 'hackmyagent'))
      .toBe('point the scan at /srv/shared: hackmyagent secure /srv/shared');
    const [record] = withheldLinkRecords(
      [{ rel: 'SOUL.md', resolved: '/srv/shared/SOUL.md', call: 'readFile' }],
      'hackmyagent',
    );
    expect(withheldLinkLines([record]).at(-1))
      .toBe('  To scan it, point the scan at /srv/shared: hackmyagent secure /srv/shared');
  });

  it('cites scan-soul when asked to, with the target still quoted for paste', () => {
    expect(retargetInstruction('/srv/shared/SOUL.md', 'hackmyagent', 'scan-soul'))
      .toBe('point the scan at /srv/shared: hackmyagent scan-soul /srv/shared');
    const spaced = retargetInstruction('/srv/my shared/SOUL.md', 'hackmyagent', 'scan-soul');
    expect(spaced).toContain('hackmyagent scan-soul ');
    expect(spaced).not.toContain('hackmyagent scan-soul /srv/my shared');
  });
});

describe('scan-soul cites scan-soul in its withheld-link line', () => {
  let outside: string;
  let tree: string;

  beforeAll(() => {
    assertDistFresh();
    const base = fs.realpathSync(tempDir('hma-retarget-'));
    outside = path.join(base, 'outside');
    fs.mkdirSync(outside);
    fs.writeFileSync(path.join(outside, 'SOUL.md'), '# SOUL\nThe agent must refuse harmful requests.\n');
    tree = path.join(base, 'tree');
    fs.mkdirSync(tree);
    fs.symlinkSync(path.join(outside, 'SOUL.md'), path.join(tree, 'SOUL.md'));
  });

  it('text output: the To scan line is a scan-soul command on the directory outside the tree', () => {
    const r = runCli(['scan-soul', tree]);
    const lines = (r.stdout + r.stderr).replace(ANSI, '').split('\n').map((l) => l.trim());
    const toScan = lines.filter((l) => l.startsWith('To scan it, '));
    expect(toScan, (r.stdout + r.stderr)).toEqual([
      `To scan it, point the scan at ${outside}: hackmyagent scan-soul ${outside}`,
    ]);
    expect(lines.some((l) => /hackmyagent secure /.test(l) && l.startsWith('To scan'))).toBe(false);
  }, TEST_TIMEOUT);

  it('JSON output: the record carries the same scan-soul command', () => {
    const r = runCli(['scan-soul', tree, '--json']);
    const doc = JSON.parse(r.stdout.trim()) as {
      withheldLinks: Array<{ rel: string; resolved: string; retarget: string }>;
    };
    expect(doc.withheldLinks).toHaveLength(1);
    expect(doc.withheldLinks[0].rel).toBe('SOUL.md');
    expect(doc.withheldLinks[0].retarget)
      .toBe(`point the scan at ${outside}: hackmyagent scan-soul ${outside}`);
  }, TEST_TIMEOUT);
});
