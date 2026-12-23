/**
 * The MCP-001 fix changes a filesystem server's `/` to `./data`. When the
 * project has no `data` directory, the server cannot start on the fixed config,
 * and the fix summary named only the finding it had fixed. The fix now says
 * that the directory is missing, and never says that the server works.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const MISSING = './data is not an existing directory in this project';
const NOT_CHECKED = 'Server startup was not checked.';

/** Stands in for a filesystem server: it exits 1 unless its root is a directory. */
const SERVER = `
const fs = require('node:fs');
const root = process.argv[2];
if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
  console.error('not a directory: ' + root);
  process.exit(1);
}
console.log('ready');
`;

function project(root: string): string {
  const dir = tempDir('hma-mcp001-directory-');
  fs.writeFileSync(
    path.join(dir, 'package.json'),
    JSON.stringify({ name: 'test-project', version: '1.0.0', dependencies: { '@modelcontextprotocol/sdk': '^1.0.0' } }),
  );
  fs.writeFileSync(path.join(dir, 'server.cjs'), SERVER);
  fs.writeFileSync(
    path.join(dir, 'mcp.json'),
    JSON.stringify({ mcpServers: { filesystem: { command: 'node', args: ['server.cjs', root] } } }, null, 2),
  );
  return dir;
}

function serverArgs(dir: string): string[] {
  return JSON.parse(fs.readFileSync(path.join(dir, 'mcp.json'), 'utf-8')).mcpServers.filesystem.args;
}

/** Runs the fixture server with the arguments the config on disk gives it. */
function start(dir: string) {
  return spawnSync(process.execPath, serverArgs(dir), { cwd: dir, encoding: 'utf-8', timeout: 30_000 });
}

async function fix(dir: string) {
  const result = await new HardeningScanner().scan({ targetDir: dir, autoFix: true });
  const finding = result.findings.find((f) => f.checkId === 'MCP-001');
  expect(finding?.fixed).toBe(true);
  expect(finding?.fixVerified).toBe(true);
  return finding!;
}

describe('MCP-001 fix names a replacement directory that does not exist', { timeout: 120_000 }, () => {
  it('flags the missing directory, and the server starts once it is created', async () => {
    const dir = project('/');

    const finding = await fix(dir);

    expect(serverArgs(dir)).toEqual(['server.cjs', './data']);
    expect(finding.fixMessage).toContain(MISSING);
    expect(finding.fixMessage).toContain(NOT_CHECKED);
    expect(fs.existsSync(path.join(dir, 'data'))).toBe(false);
    expect(start(dir).status).toBe(1);

    fs.mkdirSync(path.join(dir, 'data'));
    const started = start(dir);
    expect(started.stdout.trim()).toBe('ready');
    expect(started.status).toBe(0);
  });

  it('flags a file named data, which is not a directory', async () => {
    const dir = project('/');
    fs.writeFileSync(path.join(dir, 'data'), 'not a directory\n');

    expect((await fix(dir)).fixMessage).toContain(MISSING);
  });

  it('flags nothing missing when the directory exists', async () => {
    const dir = project('/');
    fs.mkdirSync(path.join(dir, 'data'));

    const finding = await fix(dir);

    expect(finding.fixMessage).toBe(`Changed the filesystem path to ./data. ${NOT_CHECKED}`);
    expect(start(dir).status).toBe(0);
  });

  it('flags nothing missing for ~, which becomes the project directory', async () => {
    const dir = project('~');

    const finding = await fix(dir);

    expect(finding.fixMessage).toBe(`Changed the filesystem path to ./. ${NOT_CHECKED}`);
    expect(start(dir).status).toBe(0);
  });

  it('reports no fix text when nothing was fixed', async () => {
    const result = await new HardeningScanner().scan({ targetDir: project('/') });

    const finding = result.findings.find((f) => f.checkId === 'MCP-001');
    expect(finding?.passed).toBe(false);
    expect(finding?.severity).toBe('high');
    expect(finding?.fixMessage).toBeUndefined();
  });

  describe('in the text report', () => {
    beforeAll(assertDistFresh);

    it('secure --fix prints the missing directory under the fixed finding', () => {
      const dir = project('/');
      const home = tempDir('hma-mcp001-home-');

      const res = spawnSync(process.execPath, [BUILT_CLI, 'secure', dir, '--fix', '--static-only'], {
        encoding: 'utf-8',
        timeout: 100_000,
        env: { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: home },
      });

      const lines = res.stdout.split('\n');
      const at = lines.findIndex((l) => l.includes('[MCP-001] mcp.json'));
      expect(at, res.stdout + res.stderr).toBeGreaterThan(-1);
      expect(lines[at + 1]).toContain(MISSING);
      expect(lines[at + 1]).toContain(NOT_CHECKED);
    });
  });
});
