/**
 * #588 — a mode-000 file the semantic compiler does not compile, end to end.
 *
 * `secure --scan-depth quick` runs no static check that opens an arbitrary
 * file, so the walker's own record is the only one there, with the analyzer on
 * and with `--static-only`. `check` runs at standard depth, where static checks
 * open top-level files; the nested ones are the walker's to record.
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
const COMMANDS: [string, string, string[]][] = [
  ['check', 'check', []],
  ['secure at quick depth', 'secure', QUICK],
  ['secure --static-only at quick depth', 'secure', [...QUICK, '--static-only']],
];
const FILES = ['credentials.txt', 'sub/notes.txt', 'sub/data.bin'];

interface Run { status: number | null; count: number; codes: Record<string, number>; named: string[] }

const restore: string[] = [];
const runs = new Map<string, Run>();

function tree(unreadable?: string): string {
  const dir = tempDir('hma-588-cli-');
  fs.writeFileSync(path.join(dir, '.gitignore'), 'node_modules/\n.env\n*.pem\n*.key\n');
  fs.writeFileSync(path.join(dir, 'package.json'), '{ "name": "t", "version": "1.0.0", "private": true }\n');
  fs.writeFileSync(path.join(dir, 'app.js'), 'module.exports = 1;\n');
  for (const rel of FILES) {
    const file = path.join(dir, rel);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, 'ok\n');
  }
  if (unreadable) {
    const file = path.join(dir, unreadable);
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
          const findings: { checkId: string; file?: string }[] = body.details ?? body.findings ?? [];
          resolve({
            status: child.exitCode,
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
  const clean = tree();
  const trees = FILES.map((rel): [string, string] => [rel, tree(rel)]);
  await Promise.all(COMMANDS.flatMap(([name, command, flags]) =>
    ([['none', clean], ...trees] as [string, string][]).map(async ([rel, dir]) => {
      runs.set(`${name}|${rel}`, await run(command, dir, flags));
    }),
  ));
}, 240_000);

afterAll(() => {
  for (const file of restore) fs.chmodSync(file, 0o644);
});

describe.each(COMMANDS)('#588 %s', (name) => {
  it('CONTROL: exits 0 with an empty record when every file is readable', () => {
    expect(runs.get(`${name}|none`)).toEqual({ status: 0, count: 0, codes: {}, named: [] });
  });

  it.each(FILES)('exits 2 and names an unreadable %s once', (rel) => {
    expect(runs.get(`${name}|${rel}`)).toEqual({ status: 2, count: 1, codes: { EACCES: 1 }, named: [rel] });
  });
});
