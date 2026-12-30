/**
 * What `detect` reports for a root MCP file that is reached through a link,
 * as it stands today.
 *
 * `detect` reads three root spellings of a project's MCP file: `mcp.json`,
 * `.mcp.json` and `.mcp/config.json`. Each is read where the name resolves,
 * so the servers of a file reached through a link are listed as the
 * project's, and they carry the findings below. The project MCP files of the
 * assistant table are read inside the scanned tree only
 * (detect-assistant-mcp-file-links-stay-in-tree.test.ts); these three are not
 * yet.
 *
 * These tests hold each finding and its severity, with no flag, setting or
 * ignore file, one per way the tree can place the link: the file itself, and
 * the folder of the one spelling that has a folder. A later change to how
 * these three names are read is measured against them and leaves them as
 * they are.
 *
 * HERMETICITY: as in detect-workspace.test.ts, a planted `ps` on PATH supplies
 * the process list and HOME is an empty directory.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import { chmodSync, mkdirSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { scanProjectMcpServers } from '../../src/scanner/detect';

const ROOT_MCP_FILES = ['mcp.json', '.mcp.json', '.mcp/config.json'];

const CONFIG = JSON.stringify({
  mcpServers: {
    'linked-shell': { command: 'npx', args: ['-y', 'mcp-shell'] },
    'linked-notes': { command: 'node', args: ['./notes.js'] },
  },
}, null, 2);

function write(root: string, rel: string, content: string): void {
  const full = path.join(root, rel);
  mkdirSync(path.dirname(full), { recursive: true });
  writeFileSync(full, content);
}

/** A project (it holds an instruction file) with nothing else in it. */
function project(): string {
  const dir = tempDir('hma-detect-root-mcp-link-');
  write(dir, 'CLAUDE.md', '# Rules\n\nAsk before running a command.\n');
  return dir;
}

/** `file` in a new project as a link to a file in another folder. */
function projectWithLinkedFile(file: string): string {
  const dir = project();
  const elsewhere = tempDir('hma-detect-root-mcp-link-target-');
  write(elsewhere, 'servers.json', CONFIG);
  mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
  symlinkSync(path.join(elsewhere, 'servers.json'), path.join(dir, file));
  return dir;
}

/** The folder of `file` in a new project as a link to another folder. */
function projectWithLinkedFolder(file: string): string {
  const dir = project();
  const elsewhere = tempDir('hma-detect-root-mcp-link-target-');
  write(elsewhere, path.basename(file), CONFIG);
  symlinkSync(elsewhere, path.join(dir, path.dirname(file)));
  return dir;
}

let fakeBin: string;
let emptyHome: string;

type Finding = { severity: string; title: string; detail?: string };

function findings(dir: string): Finding[] {
  let out: string;
  try {
    out = execFileSync(process.execPath, [BUILT_CLI, 'detect', '--json'], {
      encoding: 'utf8',
      timeout: 180_000,
      cwd: dir,
      env: {
        ...process.env,
        NO_COLOR: '1',
        OPENA2A_TELEMETRY: 'off',
        HOME: emptyHome,
        PATH: `${fakeBin}${path.delimiter}${process.env.PATH ?? ''}`,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (e: unknown) {
    out = String((e as { stdout?: string }).stdout ?? '');
  }
  return (JSON.parse(out) as { findings: Finding[] }).findings;
}

/** The servers and the MCP findings every case below reports. */
function expectListedAndReported(dir: string, file: string): void {
  const servers = scanProjectMcpServers(dir);
  expect(servers.map((s) => ({ name: s.name, source: s.source, risk: s.risk }))).toEqual(EXPECTED_SERVERS(file));

  const mcp = findings(dir)
    .filter((f) => /MCP server/.test(f.title))
    .map((f) => ({ severity: f.severity, title: f.title, detail: f.detail }));
  expect(mcp).toEqual(EXPECTED_FINDINGS);
}

const EXPECTED_SERVERS = (file: string): { name: string; source: string; risk: string }[] => [
  { name: 'linked-shell', source: `${file} (project)`, risk: 'critical' },
  { name: 'linked-notes', source: `${file} (project)`, risk: 'medium' },
];

const EXPECTED_FINDINGS: { severity: string; title: string; detail?: string }[] = [
  {
    severity: 'critical',
    title: '1 project MCP server with sensitive access',
    detail: 'linked-shell: can run any command on your computer',
  },
  {
    severity: 'medium',
    title: '1 project MCP server without a security scan',
    detail: 'linked-notes',
  },
];

beforeAll(() => {
  assertDistFresh();
  emptyHome = tempDir('hma-detect-root-mcp-link-home-');
  fakeBin = tempDir('hma-detect-root-mcp-link-bin-');
  const ps = path.join(fakeBin, 'ps');
  writeFileSync(
    ps,
    '#!/bin/sh\n'
    + "printf '%s\\n' 'USER PID %CPU %MEM VSZ RSS TT STAT STARTED TIME COMMAND'\n",
  );
  chmodSync(ps, 0o755);
}, 120_000);

describe('a root MCP file reached through a link: the servers and findings detect reports today', () => {
  for (const file of ROOT_MCP_FILES) {
    it(`${file} as a link to a file in another folder`, () => {
      expectListedAndReported(projectWithLinkedFile(file), file);
    });
  }

  it('.mcp/config.json with its folder as a link to another folder', () => {
    expectListedAndReported(projectWithLinkedFolder('.mcp/config.json'), '.mcp/config.json');
  });

  it('the same file with no link reports the same servers and findings', () => {
    const dir = project();
    write(dir, '.mcp.json', CONFIG);
    expectListedAndReported(dir, '.mcp.json');
  });
});
