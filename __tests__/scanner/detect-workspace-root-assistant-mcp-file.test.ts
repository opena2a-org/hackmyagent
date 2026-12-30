/**
 * A workspace root that holds an assistant's project MCP file still gets the
 * list of the projects below it.
 *
 * `detect` picks its report from the target: a target that is itself an agent
 * project renders its own report, and a target that is not one and holds some
 * renders every project below it, with the worst project's exit code. Which
 * files make a folder an agent project is therefore part of what the run
 * reports.
 *
 * `detect` reads the project MCP file of every record of the assistant table
 * (`.cursor/mcp.json`, `.vscode/mcp.json`) in a project it scans. Those files
 * are read, and they are not project markers: the marker list is the one the
 * command had before the table.
 *
 * WHAT THIS PINS, for each such file:
 *   1. a workspace root with the file and a child project with findings
 *      reports the child's findings and exits 1, and the JSON document is the
 *      one the same tree gives without the file;
 *   2. the text report of that root names the child and its findings;
 *   3. `discoverAgentProjects` finds the same folders with and without it;
 *   4. a target that holds the file and no project below it has its servers
 *      listed, so the file is read.
 *
 * HERMETICITY: as in detect-workspace.test.ts, a planted `ps` on PATH supplies
 * the process list and HOME is an empty directory, so everything asserted on
 * comes from the tree the test writes.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import { chmodSync, mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { ASSISTANTS } from '../../src/assistants';
import { discoverAgentProjects } from '../../src/scanner/detect';

/** Shaped like the real thing, obviously not real. */
const FAKE_ANTHROPIC = ['sk', '-ant-api03-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE'].join('');

/** The root spellings: project markers before the assistant table, and now. */
const ROOT_MCP_FILES = ['mcp.json', '.mcp.json', '.mcp/config.json'];

/** Every assistant's project MCP file that is not a root spelling, with its key. */
const ASSISTANT_FILES = ASSISTANTS.flatMap((a) =>
  a.projectMcpConfigs
    .filter((c) => !ROOT_MCP_FILES.includes(c.path))
    .map((c) => ({ assistant: a.name, file: c.path, key: c.key })),
);

const CHILD = 'deploy-runbook-agent';

let fakeBin: string;
let emptyHome: string;

function write(root: string, rel: string, content: string): void {
  const full = path.join(root, rel);
  mkdirSync(path.dirname(full), { recursive: true });
  writeFileSync(full, content);
}

/** A workspace root with one child project: a shell MCP server and a key in its settings. */
function workspaceRoot(): string {
  const root = tempDir('hma-detect-root-mcp-');
  write(root, `${CHILD}/.mcp.json`, JSON.stringify({
    mcpServers: { shell: { command: 'npx', args: ['-y', 'mcp-shell'] } },
  }, null, 2));
  write(root, `${CHILD}/.claude/settings.json`, JSON.stringify({
    env: { ANTHROPIC_API_KEY: FAKE_ANTHROPIC },
  }, null, 2));
  write(root, 'plain-lib/package.json', '{"name":"plain","version":"1.0.0"}\n');
  return root;
}

/** The assistant's MCP file at the root, declaring one shell server under its key. */
function writeAssistantFile(root: string, file: string, key: string): void {
  write(root, file, JSON.stringify({
    [key]: { 'root-shell': { command: 'npx', args: ['-y', 'mcp-shell'] } },
  }, null, 2));
}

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

/** The JSON document without the time each scan was taken. */
function withoutTimestamps(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(withoutTimestamps);
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>)
        .filter(([k]) => k !== 'scanTimestamp')
        .map(([k, v]) => [k, withoutTimestamps(v)]),
    );
  }
  return value;
}

type Finding = { severity: string; title: string };
type WorkspaceDoc = {
  rootIsProject: boolean;
  summary: { projects: number; projectsNeedingAction: number; critical: number };
  projects: { scanDirectory: string; findings: Finding[]; mcpServers: { name: string }[] }[];
};

beforeAll(() => {
  assertDistFresh();
  emptyHome = tempDir('hma-detect-root-mcp-home-');
  fakeBin = tempDir('hma-detect-root-mcp-bin-');
  const ps = path.join(fakeBin, 'ps');
  writeFileSync(
    ps,
    '#!/bin/sh\n'
    + "printf '%s\\n' 'USER PID %CPU %MEM VSZ RSS TT STAT STARTED TIME COMMAND'\n",
  );
  chmodSync(ps, 0o755);
}, 120_000);

describe('a workspace root that holds an assistant project MCP file', () => {
  it('covers the project MCP files of Cursor and VS Code', () => {
    expect(ASSISTANT_FILES.map((f) => f.file)).toEqual(
      expect.arrayContaining(['.cursor/mcp.json', '.vscode/mcp.json']),
    );
  });

  for (const { assistant, file, key } of ASSISTANT_FILES) {
    describe(`${assistant}: ${file}`, () => {
      it('reports the child project with its findings and exits 1, as the same tree does without the file', () => {
        const root = workspaceRoot();
        const before = run(['--json'], root);
        expect(before.code, `exit code without the file; stderr was:\n${before.err}`).toBe(1);
        const beforeDoc = JSON.parse(before.out) as WorkspaceDoc;
        // The baseline is the workspace list with real findings in it.
        expect(beforeDoc.projects).toHaveLength(1);
        expect(beforeDoc.projects[0].findings.map((f) => f.severity)).toContain('critical');

        writeAssistantFile(root, file, key);
        const after = run(['--json'], root);

        expect(after.code, `exit code with ${file}; stderr was:\n${after.err}`).toBe(1);
        const afterDoc = JSON.parse(after.out) as WorkspaceDoc;
        expect(afterDoc.rootIsProject).toBe(false);
        expect(afterDoc.summary.projects).toBe(1);
        expect(afterDoc.summary.projectsNeedingAction).toBe(1);
        expect(afterDoc.projects).toHaveLength(1);
        expect(afterDoc.projects[0].scanDirectory.endsWith(CHILD)).toBe(true);
        expect(afterDoc.projects[0].mcpServers.map((s) => s.name)).toEqual(['shell']);
        expect(afterDoc.projects[0].findings).toEqual(beforeDoc.projects[0].findings);
        expect(withoutTimestamps(afterDoc)).toEqual(withoutTimestamps(beforeDoc));
      });

      it('names the child project and its findings in the text report', () => {
        const root = workspaceRoot();
        const before = run([], root);
        writeAssistantFile(root, file, key);

        const after = run([], root);

        expect(after.code, `exit code; stdout was:\n${after.out}`).toBe(1);
        expect(after.out).toContain('Shadow AI agents (1)');
        expect(after.out).toContain(CHILD);
        expect(after.out).toContain('CRITICAL');
        expect(after.out).toContain(`Fix: hackmyagent secure ${CHILD}`);
        expect(after.out).not.toContain(FAKE_ANTHROPIC);
        expect(after.out).toBe(before.out);
        expect(before.code).toBe(1);
      });

      it('discovers the same projects with and without the file', () => {
        const root = workspaceRoot();
        const before = discoverAgentProjects(root, 4);
        expect(before).toEqual([path.join(root, CHILD)]);

        writeAssistantFile(root, file, key);

        expect(discoverAgentProjects(root, 4)).toEqual(before);
      });

      it('lists the servers of the file when the target has no project below it', () => {
        const target = tempDir('hma-detect-root-mcp-only-');
        writeAssistantFile(target, file, key);

        const { out, code } = run(['--json'], target);

        expect(code, `exit code; stdout was:\n${out}`).toBe(1);
        const doc = JSON.parse(out) as {
          mcpServers: { name: string; source: string; risk: string }[];
          findings: Finding[];
        };
        expect(doc).not.toHaveProperty('projects');
        expect(doc.mcpServers).toEqual([
          expect.objectContaining({ name: 'root-shell', source: `${file} (project)`, risk: 'critical' }),
        ]);
        expect(doc.findings.map((f) => f.severity)).toContain('critical');
      });
    });
  }
});
