/**
 * `detect` and `secure` read the same assistant files.
 *
 * Each record of the assistant table has a fixture tree
 * (test-fixtures/assistants/<id>/tree.json). This writes each tree to a
 * temporary folder and runs both readers on it: `detect`'s project scans and
 * the file discovery `secure` analyses. Both must report every MCP server and
 * every instruction file of the fixture.
 *
 * Before the table, `detect` read three root spellings only, so the servers
 * in Cursor's and VS Code's project MCP files were in `secure`'s report and
 * absent from `detect`'s.
 */

import { describe, it, expect, afterEach } from 'vitest';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, sep } from 'node:path';
import { tempDir } from '../helpers/temp-dir';
import { ASSISTANTS, type Assistant } from '../../src/assistants';
import { scanAiConfigs, scanGlobalMcpServers, scanProjectMcpServers } from '../../src/scanner/detect';
import { StructuralAnalyzer } from '../../src/semantic/structural';
import { mcpServerEntries } from '../../src/mcp-clients';

const FIXTURES = join(__dirname, '../../test-fixtures/assistants');

type Tree = Record<string, unknown>;

function readTree(id: string): { project: Tree; home: Tree } {
  return JSON.parse(readFileSync(join(FIXTURES, id, 'tree.json'), 'utf-8'));
}

/** Write a fixture tree under `root`: a key ending in `/` is a folder, a
 *  string is a file's text, an object is a file's JSON. */
function writeTree(root: string, tree: Tree): void {
  for (const [rel, value] of Object.entries(tree)) {
    const parts = rel.split('/').filter((p) => p !== '');
    if (parts.length === 0 || parts.includes('..') || rel.startsWith('/')) {
      throw new Error(`fixture path leaves its tree: ${rel}`);
    }
    const full = join(root, parts.join(sep));
    if (rel.endsWith('/')) {
      mkdirSync(full, { recursive: true });
      continue;
    }
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, typeof value === 'string' ? value : `${JSON.stringify(value, null, 2)}\n`);
  }
}

/** The server names a fixture config holds under the record's key. */
function serverNames(tree: Tree, rel: string, key: string): string[] {
  const config = tree[rel] as Record<string, Record<string, unknown>>;
  return Object.keys(config[key]);
}

const withProjectFiles = ASSISTANTS.filter(
  (a) => a.projectMcpConfigs.length > 0 || a.instructionFiles.length > 0,
);
const withHomeFiles = ASSISTANTS.filter((a) => a.homeMcpConfigs.some((c) => c.os !== 'win32'));

describe('detect and secure report every MCP server and instruction file of each fixture project', () => {
  it('there are fixture projects to compare', () => {
    expect(withProjectFiles.map((a) => a.id)).toEqual(
      expect.arrayContaining(['claude-code', 'cursor', 'vscode']),
    );
  });

  for (const a of withProjectFiles) {
    describe(a.name, () => {
      function project(): { dir: string; tree: Tree } {
        const dir = tempDir(`hma-assistant-${a.id}-`);
        const { project: tree } = readTree(a.id);
        writeTree(dir, tree);
        return { dir, tree };
      }

      for (const config of a.projectMcpConfigs) {
        it(`detect reports every server in ${config.path}`, () => {
          const { dir, tree } = project();
          const expected = serverNames(tree, config.path, config.key);
          expect(expected.length).toBeGreaterThan(0);

          const reported = scanProjectMcpServers(dir).map((s) => s.name);

          expect(reported).toEqual(expect.arrayContaining(expected));
        });

        it(`secure reads every server in ${config.path}`, async () => {
          const { dir, tree } = project();
          const expected = serverNames(tree, config.path, config.key);

          const files = await new StructuralAnalyzer().discoverFiles(dir);
          const file = files.find((f) => f.path.split(sep).join('/') === config.path);

          expect(file, `secure did not read ${config.path}`).toBeDefined();
          expect(file!.type).toBe('mcp_config');
          const read = mcpServerEntries(JSON.parse(file!.content)).map(([name]) => name);
          expect(read).toEqual(expect.arrayContaining(expected));
        });
      }

      for (const instructions of a.instructionFiles) {
        it(`detect reports ${instructions}`, () => {
          const { dir } = project();

          const reported = scanAiConfigs(dir);

          expect(reported.map((c) => c.file)).toContain(instructions);
          expect(reported.find((c) => c.file === instructions)!.tool).toBe(a.name);
        });

        it(`secure reads ${instructions}`, async () => {
          const { dir } = project();

          const files = await new StructuralAnalyzer().discoverFiles(dir);
          const file = files.find((f) => f.path.split(sep).join('/') === instructions);

          expect(file, `secure did not read ${instructions}`).toBeDefined();
          expect(file!.type).toBe('agent_instructions');
        });
      }
    });
  }
});

describe('detect reports every MCP server of each fixture home', () => {
  const savedHome = process.env.HOME;
  const savedProfile = process.env.USERPROFILE;
  const savedAppData = process.env.APPDATA;

  afterEach(() => {
    const restore = (name: string, value: string | undefined): void => {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    };
    restore('HOME', savedHome);
    restore('USERPROFILE', savedProfile);
    restore('APPDATA', savedAppData);
  });

  function homeServers(a: Assistant): { expected: string[]; reported: string[] } {
    const home = tempDir(`hma-assistant-home-${a.id}-`);
    const { home: tree } = readTree(a.id);
    writeTree(home, tree);
    process.env.HOME = home;
    process.env.USERPROFILE = home;
    delete process.env.APPDATA;
    const expected = a.homeMcpConfigs
      .filter((c) => c.os !== 'win32')
      .flatMap((c) => serverNames(tree, c.path, c.key));
    return { expected, reported: scanGlobalMcpServers().map((s) => s.name) };
  }

  it('there are fixture homes to read', () => {
    expect(withHomeFiles.length).toBeGreaterThan(0);
  });

  for (const a of withHomeFiles) {
    it(a.name, () => {
      const { expected, reported } = homeServers(a);

      expect(expected.length).toBeGreaterThan(0);
      expect(reported).toEqual(expect.arrayContaining(expected));
    });
  }

  it('a home file whose root is not a server map yields its servers and none of its other keys', () => {
    const claude = ASSISTANTS.find((a) => a.id === 'claude-code')!;

    const { reported } = homeServers(claude);

    expect(reported).toContain('claude-code-user');
    expect(reported).not.toContain('numStartups');
    expect(reported).not.toContain('projects');
  });
});
