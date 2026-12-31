/**
 * #588 — the exit code over a mode-000 file the semantic compiler does not
 * compile, when the same tree also holds a critical finding.
 *
 * `secure` settles 2 for an unread input above a critical or high finding, so
 * recording `credentials.txt` at quick depth moves such a run from 1 to 2.
 * `check` settles 1 for a critical or high finding above an unread input, so
 * its exit code stays 1 and the record carries the file beside it.
 *
 * Every run is a separate process over a tree nothing writes to, so they are
 * started together.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execFile } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFreshIfPresent, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const QUICK = ['--scan-depth', 'quick'];
const SECURE: [string, string[]][] = [
  ['secure at quick depth', QUICK],
  ['secure --static-only at quick depth', [...QUICK, '--static-only']],
];
const UNREADABLE = 'credentials.txt';
// Assembled here so no scanner of this repository reads it as a key.
const KEY = ['sk', '-proj-', 'FAKE', 'abcdefghijklmnopqrstuvwxyz0123456789ABCD'].join('');

interface Run { status: number | null; critical: boolean; count: number; codes: Record<string, number>; named: string[] }

const restore: string[] = [];
const runs = new Map<string, Run>();

function tree(unreadable: boolean): string {
  const dir = tempDir('hma-588-critical-');
  fs.writeFileSync(path.join(dir, '.gitignore'), 'node_modules/\n.env\n*.pem\n*.key\n');
  fs.writeFileSync(path.join(dir, 'package.json'), '{ "name": "t", "version": "1.0.0", "private": true }\n');
  fs.writeFileSync(path.join(dir, 'app.js'), 'module.exports = 1;\n');
  fs.writeFileSync(
    path.join(dir, 'mcp.json'),
    `${JSON.stringify({ mcpServers: { x: { command: 'node', args: ['s.js'], env: { OPENAI_API_KEY: KEY } } } })}\n`,
  );
  const file = path.join(dir, UNREADABLE);
  fs.writeFileSync(file, 'ok\n');
  if (unreadable) {
    fs.chmodSync(file, 0o000);
    restore.push(file);
    // The premise of every case below; a user the mode does not deny (root) stops here.
    expect(() => fs.readFileSync(file)).toThrow(/EACCES/);
  }
  return dir;
}

function run(command: string, dir: string, flags: string[]): Promise<Run> {
  const env = { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: tempDir('hma-home-') };
  return new Promise((resolve, reject) => {
    const child = execFile(
      process.execPath, [CLI, command, dir, ...flags, '--json'],
      { env, encoding: 'utf-8', timeout: 240_000, maxBuffer: 64 * 1024 * 1024 },
      (_err, stdout, stderr) => {
        try {
          const body = JSON.parse(stdout.slice(stdout.indexOf('{')));
          const findings: { checkId: string; severity?: string; passed?: boolean; file?: string }[] =
            body.details ?? body.findings ?? [];
          resolve({
            status: child.exitCode,
            critical: findings.some((f) => f.checkId === 'CRED-001' && f.severity === 'critical' && f.passed !== true && f.file === 'mcp.json'),
            count: body.coverage.unreadableInputs.count,
            codes: body.coverage.unreadableInputs.codes,
            named: findings.filter((f) => f.checkId === 'SCAN-UNREAD-001').map((f) => String(f.file)),
          });
        } catch (e) {
          reject(new Error(`${command} ${flags.join(' ')}: ${String(e)}\n${stdout}\n${stderr}`));
        }
      },
    );
  });
}

beforeAll(async () => {
  assertDistFreshIfPresent();
  const readable = tree(false);
  const locked = tree(true);
  const commands: [string, string, string[]][] = [
    ['check', 'check', []],
    ...SECURE.map(([name, flags]): [string, string, string[]] => [name, 'secure', flags]),
  ];
  await Promise.all(commands.flatMap(([name, command, flags]) =>
    ([['readable', readable], ['locked', locked]] as [string, string][]).map(async ([kind, dir]) => {
      runs.set(`${name}|${kind}`, await run(command, dir, flags));
    }),
  ));
}, 240_000);

afterAll(() => {
  for (const file of restore) fs.chmodSync(file, 0o644);
});

describe.each(SECURE)('#588 %s beside a critical finding', (name) => {
  it('CONTROL: exits 1 with an empty record when every file is readable', () => {
    expect(runs.get(`${name}|readable`)).toEqual({ status: 1, critical: true, count: 0, codes: {}, named: [] });
  });

  it('exits 2, names the unreadable file once and still reports the critical finding', () => {
    expect(runs.get(`${name}|locked`)).toEqual({
      status: 2, critical: true, count: 1, codes: { EACCES: 1 }, named: [UNREADABLE],
    });
  });
});

describe('#588 check beside a critical finding', () => {
  it('CONTROL: exits 1 with an empty record when every file is readable', () => {
    expect(runs.get('check|readable')).toEqual({ status: 1, critical: true, count: 0, codes: {}, named: [] });
  });

  it('exits 1, names the unreadable file once and still reports the critical finding', () => {
    expect(runs.get('check|locked')).toEqual({
      status: 1, critical: true, count: 1, codes: { EACCES: 1 }, named: [UNREADABLE],
    });
  });
});
