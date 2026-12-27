/**
 * The assistant table is ONE definition.
 *
 * Which files an assistant reads and which key its MCP server map is under
 * are written once, in `src/assistants/`, and every reader and writer takes
 * them from there. Built like __tests__/mcp-client-targets-contract.test.ts:
 * pinned against the SOURCE, so a later site that spells one of these paths
 * by hand fails here instead of becoming a second list.
 */

import { describe, it, expect } from 'vitest';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { ASSISTANTS, ASSISTANT_MCP_KEYS } from '../../src/assistants';
import { MCP_CLIENT_TARGETS, MCP_SERVER_MAP_KEYS } from '../../src/mcp-clients';

const REPO = join(__dirname, '../..');
const SRC = join(REPO, 'src');
const TABLE_DIR = join(SRC, 'assistants');
const FIXTURES = join(REPO, 'test-fixtures/assistants');

/** Every path and instruction file name the table records. */
const TABLE_PATHS: string[] = [
  ...new Set(
    ASSISTANTS.flatMap((a) => [
      ...a.instructionFiles,
      ...a.settingsFiles,
      ...a.projectMcpConfigs.map((c) => c.path),
      ...a.homeMcpConfigs.map((c) => c.path),
    ]),
  ),
];

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * A table path written as a whole string literal, in any quote, in any
 * letter case, with or without a leading slash: 'CLAUDE.md', "claude.md",
 * `/.cursor/mcp.json`.
 */
const PATH_LITERAL = new RegExp(
  `(['"\`])/?(?:${TABLE_PATHS.map(escapeRegExp).join('|')})\\1`,
  'i',
);

/** Comment lines carry the reasoning; they are allowed to name the paths. */
const COMMENT = /^\s*(\/\/|\*|\/\*)/;

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (full !== TABLE_DIR) out.push(...sourceFiles(full));
    } else if (/\.(ts|tsx|mts|cts|js|mjs|cjs)$/.test(entry.name) && !/\.test\.ts$/.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

function offendersIn(text: string, file: string): string[] {
  return text
    .split('\n')
    .map((line, i) => ({ n: i + 1, line }))
    .filter(({ line }) => !COMMENT.test(line) && PATH_LITERAL.test(line))
    .map(({ n, line }) => `${file}:${n}: ${line.trim()}`);
}

describe('assistant table: no path is spelled outside src/assistants/', () => {
  it('the table records paths to hold', () => {
    expect(TABLE_PATHS.length).toBeGreaterThan(15);
    expect(TABLE_PATHS).toContain('.vscode/mcp.json');
  });

  it('the scan sees a hand-spelled path, in any case and with a leading slash', () => {
    expect(offendersIn(`const a = ['mcp.json', '.cursor/mcp.json'];`, 'x.ts')).toHaveLength(1);
    expect(offendersIn(`if (name.endsWith("claude.md")) return;`, 'x.ts')).toHaveLength(1);
    expect(offendersIn('probe(`/.vscode/mcp.json`);', 'x.ts')).toHaveLength(1);
    expect(offendersIn(`  // reads '.cursorrules' when present`, 'x.ts')).toEqual([]);
    expect(offendersIn(`const generic = 'mcp.json';`, 'x.ts')).toEqual([]);
  });

  it('no source file outside src/assistants/ spells a table path as a string', () => {
    const files = sourceFiles(SRC);
    expect(files.length).toBeGreaterThan(100);

    const offenders = files.flatMap((file) =>
      offendersIn(readFileSync(file, 'utf-8'), relative(REPO, file)),
    );

    expect(offenders).toEqual([]);
  });
});

describe('assistant table: every record is complete', () => {
  it('ids are unique kebab-case and names are unique', () => {
    const ids = ASSISTANTS.map((a) => a.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(new Set(ASSISTANTS.map((a) => a.name)).size).toBe(ids.length);
    for (const id of ids) expect(id).toMatch(/^[a-z0-9]+(-[a-z0-9]+)*$/);
  });

  it('every record has its own file under src/assistants/', () => {
    for (const a of ASSISTANTS) {
      expect(existsSync(join(TABLE_DIR, `${a.id}.ts`)), `src/assistants/${a.id}.ts`).toBe(true);
    }
  });

  it('every record and every MCP config says where its facts come from', () => {
    for (const a of ASSISTANTS) {
      expect(typeof a.source, `${a.id}: source`).toBe('string');
      expect(a.source.trim(), `${a.id}: source is empty`).not.toBe('');
      const configs = [...a.projectMcpConfigs, ...a.homeMcpConfigs, ...(a.initMcpTarget ? [a.initMcpTarget] : [])];
      for (const c of configs) {
        expect(c.source.trim(), `${a.id}: ${c.path}: source is empty`).not.toBe('');
        expect(c.key.trim(), `${a.id}: ${c.path}: key is empty`).not.toBe('');
        expect(c.format).toBe('json');
      }
    }
  });

  it('a detect probe order holds each instruction and settings file once', () => {
    for (const a of ASSISTANTS) {
      if (!a.detectFileOrder) continue;
      expect([...a.detectFileOrder].sort(), a.id).toEqual([...a.instructionFiles, ...a.settingsFiles].sort());
    }
  });

  it('paths are relative and forward-slashed', () => {
    for (const p of TABLE_PATHS) {
      expect(p.startsWith('/'), p).toBe(false);
      expect(p.includes('\\'), p).toBe(false);
      expect(p.split('/').includes('..'), p).toBe(false);
    }
  });

  it('the init-mcp targets and the server-map keys are the table\'s', () => {
    const fromTable = ASSISTANTS.filter((a) => a.initMcpTarget).map((a) => ({
      name: a.name,
      configPath: a.initMcpTarget!.path,
      mcpKey: a.initMcpTarget!.key,
    }));
    expect(MCP_CLIENT_TARGETS).toEqual(fromTable);
    for (const key of MCP_SERVER_MAP_KEYS) expect(ASSISTANT_MCP_KEYS).toContain(key);
  });
});

interface FixtureTree {
  project: Record<string, unknown>;
  home: Record<string, unknown>;
}

function readTree(id: string): FixtureTree {
  return JSON.parse(readFileSync(join(FIXTURES, id, 'tree.json'), 'utf-8')) as FixtureTree;
}

/** A tree holds `rel` as a file, or as a folder (a key under it or `rel/`). */
function holds(tree: Record<string, unknown>, rel: string): boolean {
  return Object.keys(tree).some((key) => key === rel || key.startsWith(`${rel}/`));
}

describe('assistant table: every record has a fixture', () => {
  it('every record has test-fixtures/assistants/<id>/tree.json with both trees', () => {
    for (const a of ASSISTANTS) {
      const file = join(FIXTURES, a.id, 'tree.json');
      expect(existsSync(file), `no fixture for ${a.id}: ${relative(REPO, file)}`).toBe(true);
      const tree = readTree(a.id);
      expect(tree.project, `${a.id}: project tree`).toBeTypeOf('object');
      expect(tree.home, `${a.id}: home tree`).toBeTypeOf('object');
    }
  });

  it('no fixture folder is left without a record', () => {
    const folders = readdirSync(FIXTURES).filter((name) => statSync(join(FIXTURES, name)).isDirectory());
    expect(folders.sort()).toEqual(ASSISTANTS.map((a) => a.id).sort());
  });

  it('each fixture holds every file of its record, with each server map under the recorded key', () => {
    for (const a of ASSISTANTS) {
      const tree = readTree(a.id);
      for (const rel of [...a.instructionFiles, ...a.settingsFiles]) {
        expect(holds(tree.project, rel), `${a.id}: project tree lacks ${rel}`).toBe(true);
      }
      for (const c of a.projectMcpConfigs) {
        const config = tree.project[c.path] as Record<string, unknown> | undefined;
        expect(config, `${a.id}: project tree lacks ${c.path}`).toBeTypeOf('object');
        expect(Object.keys((config as Record<string, object>)[c.key] ?? {}).length, `${a.id}: ${c.path} has no server under ${c.key}`).toBeGreaterThan(0);
      }
      // A `win32` path is relative to %APPDATA%, outside the home tree.
      for (const c of a.homeMcpConfigs.filter((h) => h.os !== 'win32')) {
        const config = tree.home[c.path] as Record<string, unknown> | undefined;
        expect(config, `${a.id}: home tree lacks ${c.path}`).toBeTypeOf('object');
        expect(Object.keys((config as Record<string, object>)[c.key] ?? {}).length, `${a.id}: ${c.path} has no server under ${c.key}`).toBeGreaterThan(0);
      }
    }
  });
});
