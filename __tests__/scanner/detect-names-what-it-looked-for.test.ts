/**
 * `detect` says which assistants it looked for.
 *
 * "No AI agents, MCP servers, or AI configs detected" and "All detected AI
 * tools have governance in place" are both true only of the assistants the
 * command's lists name. Neither line said so, and the coverage figure counts
 * five surfaces, not products, so a reader on a machine that runs an
 * assistant the lists do not name could not tell the report had not looked
 * for it.
 *
 * Under either line the text report now prints one line with the names, and
 * the JSON document carries the same names as `coverage.assistants`.
 *
 * HERMETICITY: `detect` shells out to `ps aux` and reads machine-wide tool
 * configs under the home directory, so a planted `ps` that lists no process
 * and an empty HOME make every run here the same on every host.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { assistantsLookedFor, lookedForLine } from '../../src/scanner/detect';

const DETECT_SOURCE = readFileSync(path.join(__dirname, '../../src/scanner/detect.ts'), 'utf-8');

let base: string;
let emptyDir: string;
let fakeBin: string;

function run(args: string[], cwd: string = base): { status: number | null; stdout: string; stderr: string } {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    NO_COLOR: '1',
    OPENA2A_TELEMETRY: 'off',
    HOME: fakeBin,
    PATH: `${fakeBin}${path.delimiter}${process.env.PATH ?? ''}`,
  };
  delete env.APPDATA;
  delete env.HMA_CLI_PREFIX;
  const r = spawnSync(process.execPath, [BUILT_CLI, ...args], {
    encoding: 'utf8',
    timeout: 120_000,
    cwd,
    env,
  });
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

/** The body of one `const NAME ... = [ ... ];` table in the detect source. */
function tableBody(name: string): string {
  const start = DETECT_SOURCE.indexOf(`const ${name}:`);
  expect(start, `${name} was not found in src/scanner/detect.ts`).toBeGreaterThan(-1);
  const end = DETECT_SOURCE.indexOf('\n];', start);
  expect(end, `the close of ${name} was not found`).toBeGreaterThan(start);
  return DETECT_SOURCE.slice(start, end);
}

/** Every value written under `key` in a table, in the order written. */
function valuesOf(table: string, key: string): string[] {
  return [...table.matchAll(new RegExp(`\\b${key}: '([^']+)'`, 'g'))].map((m) => m[1]);
}

/**
 * The names as the three tables in the source spell them: the process list,
 * the machine-wide config list, the project config list, each name once.
 * Read from the file's text, so this does not pass by calling the function
 * under test twice.
 */
function namesInTheLists(): string[] {
  return [
    ...new Set([
      ...valuesOf(tableBody('AGENT_PATTERNS'), 'name'),
      ...valuesOf(tableBody('MCP_CONFIG_LOCATIONS'), 'tool'),
      ...valuesOf(tableBody('AI_CONFIG_PATTERNS'), 'tool'),
    ]),
  ];
}

/** The line that follows the first line containing `needle`. */
function lineAfter(text: string, needle: string): string {
  const lines = text.split('\n');
  const at = lines.findIndex((l) => l.includes(needle));
  expect(at, `"${needle}" was not printed:\n${text}`).toBeGreaterThan(-1);
  return lines[at + 1] ?? '';
}

beforeAll(() => {
  assertDistFresh();
  // Removed when this file finishes, by the afterAll vitest.setup.ts registers.
  base = tempDir('hma-looked-for-');
  emptyDir = path.join(base, 'empty');
  mkdirSync(emptyDir);
  fakeBin = path.join(base, 'bin');
  mkdirSync(fakeBin);
  const ps = path.join(fakeBin, 'ps');
  writeFileSync(
    ps,
    "#!/bin/sh\nprintf '%s\\n' 'USER PID %CPU %MEM VSZ RSS TT STAT STARTED TIME COMMAND'\n",
  );
  chmodSync(ps, 0o755);
}, 120_000);

describe('the names detect looks for come from its lists', () => {
  it('every name in the process and config lists is reported, each once, in list order', () => {
    const names = namesInTheLists();

    // Non-vacuity: the three tables were found and read.
    expect(names.length).toBeGreaterThanOrEqual(20);
    for (const known of ['Claude Code', 'Cursor', 'GitHub Copilot', 'Ollama', 'Claude Desktop', 'LangChain']) {
      expect(names).toContain(known);
    }
    expect(assistantsLookedFor()).toEqual(names);
  });

  it('the line names them all and says other assistants are not detected', () => {
    expect(lookedForLine()).toBe(
      `Looked for: ${namesInTheLists().join(', ')}. Other assistants are not detected.`,
    );
  });
});

describe('detect in an empty folder', () => {
  it('--json carries the names as coverage.assistants, with every earlier coverage field', () => {
    const r = run(['detect', '--json'], emptyDir);
    expect(r.status, r.stdout + r.stderr).toBe(0);

    const doc = JSON.parse(r.stdout) as { coverage: Record<string, unknown> };
    expect(doc.coverage.assistants).toEqual(namesInTheLists());
    expect(doc.coverage).toMatchObject({ measured: true, examined: 5, total: 5, unit: 'surface' });
    expect(Object.keys(doc.coverage).sort()).toEqual(['assistants', 'examined', 'measured', 'total', 'unit']);
  }, 180_000);

  it('the text report prints the Looked for line under "No AI agents, MCP servers, or AI configs detected"', () => {
    const r = run(['detect'], emptyDir);
    expect(r.status, r.stdout + r.stderr).toBe(0);

    expect(lineAfter(r.stdout, 'No AI agents, MCP servers, or AI configs detected').trim()).toBe(lookedForLine());
  }, 180_000);
});

describe('detect over a governed project', () => {
  it('prints the Looked for line under "All detected AI tools have governance in place"', () => {
    // One assistant's config and a governance file the tool wrote itself.
    const governed = path.join(base, 'governed');
    mkdirSync(governed);
    writeFileSync(path.join(governed, '.aiderignore'), '*.log\n');
    const hardened = run(['harden-soul', governed]);
    expect(hardened.status, hardened.stdout + hardened.stderr).toBe(0);

    const r = run(['detect', governed]);
    expect(r.status, r.stdout + r.stderr).toBe(0);
    expect(lineAfter(r.stdout, 'All detected AI tools have governance in place').trim()).toBe(lookedForLine());
  }, 240_000);
});

describe('detect over projects with findings', () => {
  it('the exit code is unchanged and --json still carries coverage.assistants', () => {
    const project = path.join(base, 'ungoverned');
    mkdirSync(project);
    writeFileSync(path.join(project, '.cursorrules'), 'Be helpful.\n');

    const text = run(['detect', project]);
    const json = run(['detect', project, '--json']);
    expect(json.status, json.stdout + json.stderr).toBe(text.status);

    const doc = JSON.parse(json.stdout) as { coverage: { assistants?: unknown }; findings: unknown[] };
    expect(doc.findings.length).toBeGreaterThan(0);
    expect(doc.coverage.assistants).toEqual(namesInTheLists());
  }, 240_000);

  it('the workspace document carries coverage.assistants too', () => {
    const workspace = path.join(base, 'workspace');
    mkdirSync(path.join(workspace, 'one'), { recursive: true });
    writeFileSync(path.join(workspace, 'one', '.cursorrules'), 'Be helpful.\n');

    const r = run(['detect', workspace, '--json']);
    const doc = JSON.parse(r.stdout) as { coverage: { assistants?: unknown }; projects?: unknown[] };
    expect(doc.projects, 'the workspace view was not rendered').toHaveLength(1);
    expect(doc.coverage.assistants).toEqual(namesInTheLists());
  }, 180_000);
});
