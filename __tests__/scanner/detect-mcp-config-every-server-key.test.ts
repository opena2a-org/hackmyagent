/**
 * `detect` lists the servers under every server-map key of an MCP config.
 *
 * Which top-level key holds the server map is the assistant's choice
 * (`mcpServers` for most, `servers` for VS Code), a file can be loaded by
 * more than one assistant, and a file an older release wrote carries the key
 * that release chose. `secure` reads every key (`mcpServerEntries`). `detect`
 * took the first key that was present, so a file with an empty map under one
 * key beside a populated map under the other listed no server.
 *
 * WHAT THIS PINS:
 *   1. an empty map under one key beside a populated map under the other
 *      lists the populated one, in both directions and in every assistant's
 *      project file;
 *   2. two populated maps list the servers of both;
 *   3. what was listed before is still listed: one key alone, a file whose
 *      root is the server map, and nothing for a file whose root is not one;
 *   4. `detect` and `secure` name the same servers for such a file.
 */
import { describe, it, expect } from 'vitest';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { tempDir } from '../helpers/temp-dir';
import { ASSISTANTS, ASSISTANT_MCP_KEYS } from '../../src/assistants';
import { parseMcpConfig, scanProjectMcpServers } from '../../src/scanner/detect';
import { mcpServerEntries } from '../../src/mcp-clients';

const ENTRY = { command: 'npx', args: ['-y', 'mcp-shell'] };

function write(root: string, rel: string, value: unknown): string {
  const full = path.join(root, rel);
  mkdirSync(path.dirname(full), { recursive: true });
  writeFileSync(full, JSON.stringify(value, null, 2));
  return full;
}

function names(value: unknown, rootIsServerMap = true): string[] {
  const file = write(tempDir('hma-detect-mcp-keys-'), 'config.json', value);
  return parseMcpConfig(file, 'test', rootIsServerMap).map((s) => s.name);
}

const PROJECT_FILES = [...new Set(ASSISTANTS.flatMap((a) => a.projectMcpConfigs.map((c) => c.path)))];

describe('detect reads every server-map key of an MCP config', () => {
  it('the keys are the ones the assistant table records, mcpServers first', () => {
    expect(ASSISTANT_MCP_KEYS.slice(0, 2)).toEqual(['mcpServers', 'servers']);
  });

  it('an empty mcpServers map beside a populated servers map lists the servers', () => {
    expect(names({ mcpServers: {}, servers: { files: ENTRY } })).toEqual(['files']);
  });

  it('an empty servers map beside a populated mcpServers map lists the servers', () => {
    expect(names({ servers: {}, mcpServers: { files: ENTRY } })).toEqual(['files']);
  });

  it('two populated maps list the servers of both, mcpServers first', () => {
    expect(names({ servers: { second: ENTRY }, mcpServers: { first: ENTRY } })).toEqual(['first', 'second']);
  });

  it('a map that is not an object beside a populated map lists the populated one', () => {
    expect(names({ mcpServers: 'none', servers: { files: ENTRY } })).toEqual(['files']);
    expect(names({ mcpServers: [], servers: { files: ENTRY } })).toEqual(['files']);
  });

  it('one key alone lists what it listed before', () => {
    expect(names({ mcpServers: { files: ENTRY } })).toEqual(['files']);
    expect(names({ servers: { files: ENTRY } })).toEqual(['files']);
    expect(names({ mcpServers: null, servers: { files: ENTRY } })).toEqual(['files']);
  });

  it('a file with neither key is read as one server map, unless its root is not one', () => {
    expect(names({ files: ENTRY, shell: ENTRY })).toEqual(['files', 'shell']);
    expect(names({ files: ENTRY, shell: ENTRY }, false)).toEqual([]);
  });

  it('a file whose root is not a server map still lists every key it carries', () => {
    expect(names({ numStartups: 4, mcpServers: {}, servers: { files: ENTRY } }, false)).toEqual(['files']);
  });

  for (const file of PROJECT_FILES) {
    it(`${file}: detect names the servers secure reads, whichever key holds them`, () => {
      const dir = tempDir('hma-detect-mcp-keys-project-');
      const config = { mcpServers: {}, servers: { 'under-servers': ENTRY } };
      write(dir, file, config);
      const config2 = { servers: {}, mcpServers: { 'under-mcp-servers': ENTRY } };
      const dir2 = tempDir('hma-detect-mcp-keys-project-');
      write(dir2, file, config2);

      expect(scanProjectMcpServers(dir).map((s) => s.name)).toEqual(mcpServerEntries(config).map(([n]) => n));
      expect(scanProjectMcpServers(dir2).map((s) => s.name)).toEqual(mcpServerEntries(config2).map(([n]) => n));
      expect(scanProjectMcpServers(dir).map((s) => s.name)).toEqual(['under-servers']);
      expect(scanProjectMcpServers(dir2).map((s) => s.name)).toEqual(['under-mcp-servers']);
    });
  }
});
