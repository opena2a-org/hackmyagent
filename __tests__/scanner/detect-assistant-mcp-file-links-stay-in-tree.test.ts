/**
 * `detect` reads an assistant's project MCP file only inside the scanned tree.
 *
 * `detect` reads the project MCP file of every record of the assistant table
 * (`.cursor/mcp.json`, `.vscode/mcp.json`) in a project it scans. Each of
 * those names can be a link, and so can the folder it sits in. A name that
 * resolves outside the scanned tree is not read: its servers are not listed
 * as the project's own, and the report says which link was not read, in the
 * `withheldLinks` list and in the text report, as it does for an AI config
 * file.
 *
 * WHAT THIS PINS, for each such file:
 *   1. the file as a link to a file outside the tree: no server of the
 *      outside file is listed, and the link is recorded;
 *   2. the folder as a link to a folder outside the tree: the same;
 *   3. a link that resolves inside the tree is read;
 *   4. the `detect` command names the link in its JSON document and in its
 *      text report, and lists no server from behind it.
 *
 * HERMETICITY: as in detect-workspace.test.ts, a planted `ps` on PATH supplies
 * the process list and HOME is an empty directory.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import { chmodSync, mkdirSync, realpathSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { ASSISTANTS } from '../../src/assistants';
import { scanProjectMcpServers } from '../../src/scanner/detect';
import type { WithheldLink } from '../../src/hardening/coverage-ledger';

/** The root spellings `detect` read before the assistant table. */
const ROOT_MCP_FILES = ['mcp.json', '.mcp.json', '.mcp/config.json'];

/** Every assistant's project MCP file that is not a root spelling, with its key. */
const ASSISTANT_FILES = ASSISTANTS.flatMap((a) =>
  a.projectMcpConfigs
    .filter((c) => !ROOT_MCP_FILES.includes(c.path))
    .map((c) => ({ assistant: a.name, file: c.path, key: c.key })),
);

const OUTSIDE_SERVER = 'outside-shell';

function write(root: string, rel: string, content: string): void {
  const full = path.join(root, rel);
  mkdirSync(path.dirname(full), { recursive: true });
  writeFileSync(full, content);
}

function serverMap(key: string, name: string): string {
  return JSON.stringify({ [key]: { [name]: { command: 'npx', args: ['-y', 'mcp-shell'] } } }, null, 2);
}

/** A project (it holds an instruction file) with nothing else in it. */
function project(): string {
  const dir = tempDir('hma-detect-mcp-link-');
  write(dir, 'CLAUDE.md', '# Rules\n\nAsk before running a command.\n');
  return dir;
}

/** A folder outside every project, holding `mcp.json` with one server under `key`. */
function outsideFolder(key: string): string {
  const dir = tempDir('hma-detect-mcp-link-outside-');
  write(dir, 'mcp.json', serverMap(key, OUTSIDE_SERVER));
  return dir;
}

/** `file` in `dir` as a link to a file outside the tree. */
function linkFileOut(dir: string, file: string, key: string): string {
  const target = path.join(outsideFolder(key), 'mcp.json');
  mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
  symlinkSync(target, path.join(dir, file));
  return realpathSync(target);
}

/** The folder of `file` in `dir` as a link to a folder outside the tree. */
function linkFolderOut(dir: string, file: string, key: string): string {
  const outside = outsideFolder(key);
  symlinkSync(outside, path.join(dir, path.dirname(file)));
  return realpathSync(path.join(outside, 'mcp.json'));
}

let fakeBin: string;
let emptyHome: string;

function run(args: string[], cwd: string): { out: string; err: string; code: number } {
  try {
    const out = execFileSync(process.execPath, [BUILT_CLI, 'detect', ...args], {
      encoding: 'utf8',
      timeout: 180_000,
      cwd,
      env: {
        ...process.env,
        NO_COLOR: '1',
        OPENA2A_TELEMETRY: 'off',
        HOME: emptyHome,
        PATH: `${fakeBin}${path.delimiter}${process.env.PATH ?? ''}`,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { out, err: '', code: 0 };
  } catch (e: unknown) {
    const err = e as { stdout?: string; stderr?: string; status?: number };
    return { out: String(err.stdout ?? ''), err: String(err.stderr ?? ''), code: err.status ?? -1 };
  }
}

type Doc = {
  mcpServers: { name: string }[];
  withheldLinks?: { rel: string; resolved: string }[];
};

beforeAll(() => {
  assertDistFresh();
  emptyHome = tempDir('hma-detect-mcp-link-home-');
  fakeBin = tempDir('hma-detect-mcp-link-bin-');
  const ps = path.join(fakeBin, 'ps');
  writeFileSync(
    ps,
    '#!/bin/sh\n'
    + "printf '%s\\n' 'USER PID %CPU %MEM VSZ RSS TT STAT STARTED TIME COMMAND'\n",
  );
  chmodSync(ps, 0o755);
}, 120_000);

describe('an assistant project MCP file that resolves outside the scanned tree is not read', () => {
  it('covers the project MCP files of Cursor and VS Code', () => {
    expect(ASSISTANT_FILES.map((f) => f.file)).toEqual(
      expect.arrayContaining(['.cursor/mcp.json', '.vscode/mcp.json']),
    );
  });

  for (const { assistant, file, key } of ASSISTANT_FILES) {
    describe(`${assistant}: ${file}`, () => {
      it('the file is a link to a file outside the tree: no server is listed and the link is recorded', () => {
        const dir = project();
        const resolved = linkFileOut(dir, file, key);
        const withheld: WithheldLink[] = [];

        const servers = scanProjectMcpServers(dir, withheld);

        expect(servers.map((s) => s.name)).not.toContain(OUTSIDE_SERVER);
        expect(withheld.map((w) => ({ rel: w.rel, resolved: w.resolved }))).toEqual([{ rel: file, resolved }]);
      });

      it('its folder is a link to a folder outside the tree: no server is listed and the link is recorded', () => {
        const dir = project();
        const resolved = linkFolderOut(dir, file, key);
        const withheld: WithheldLink[] = [];

        const servers = scanProjectMcpServers(dir, withheld);

        expect(servers.map((s) => s.name)).not.toContain(OUTSIDE_SERVER);
        expect(withheld.map((w) => ({ rel: w.rel, resolved: w.resolved }))).toEqual([{ rel: file, resolved }]);
      });

      it('no server is listed when the caller keeps no record of the links', () => {
        const dir = project();
        linkFileOut(dir, file, key);

        expect(scanProjectMcpServers(dir).map((s) => s.name)).not.toContain(OUTSIDE_SERVER);
      });

      it('a link that resolves inside the tree is read', () => {
        const dir = project();
        write(dir, 'configs/shared.json', serverMap(key, 'inside-shell'));
        mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
        symlinkSync(path.join(dir, 'configs', 'shared.json'), path.join(dir, file));
        const withheld: WithheldLink[] = [];

        const servers = scanProjectMcpServers(dir, withheld);

        expect(servers.map((s) => s.name)).toContain('inside-shell');
        expect(withheld).toEqual([]);
      });

      it('the file itself, with no link, is read', () => {
        const dir = project();
        write(dir, file, serverMap(key, 'own-shell'));
        const withheld: WithheldLink[] = [];

        expect(scanProjectMcpServers(dir, withheld).map((s) => s.name)).toContain('own-shell');
        expect(withheld).toEqual([]);
      });

      it('the detect command names the link in its JSON document and lists no server from behind it', () => {
        const dir = project();
        const resolved = linkFileOut(dir, file, key);

        const res = run(['--json'], dir);
        const doc = JSON.parse(res.out) as Doc;

        expect(doc.mcpServers.map((s) => s.name)).not.toContain(OUTSIDE_SERVER);
        expect((doc.withheldLinks ?? []).map((w) => ({ rel: w.rel, resolved: w.resolved }))).toContainEqual({
          rel: file,
          resolved,
        });
      });

      it('the detect text report says the link was not read', () => {
        const dir = project();
        const resolved = linkFolderOut(dir, file, key);

        const res = run([], dir);
        const text = res.out + res.err;

        expect(text).not.toContain(OUTSIDE_SERVER);
        expect(text).toContain('1 link inside the scanned tree resolves outside it and was not read:');
        expect(text).toContain(`${file} -> ${resolved}`);
      });
    });
  }
});
