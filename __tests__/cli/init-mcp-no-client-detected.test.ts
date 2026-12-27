/**
 * `init-mcp` no longer assumes a client.
 *
 * In a directory that showed no supported client, and with no `--tool`, the
 * command wrote one client's project file (`.mcp.json`) and reported success.
 * A person using another client got "Added HackMyAgent MCP server" at exit 0
 * and a file their assistant never loads.
 *
 * Now the command asks which client on a terminal. With no terminal it exits
 * non-zero, prints the supported clients and the option that picks one, and
 * writes no file. `--tool` and a detected client behave as before.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import {
  initMcp,
  mcpClientFromAnswer,
  NoClientDetectedError,
  supportedMcpClients,
} from '../../src/init-mcp';
import { MCP_CLIENT_TARGETS } from '../../src/mcp-clients';

/** Makes the spawned CLI read its standard input as a terminal. */
const TTY_PRELOAD = path.join(__dirname, '..', 'fixtures', 'stdin-tty-preload.cjs');

beforeAll(assertDistFresh);

function run(
  args: string[],
  opts: { cwd?: string; terminal?: boolean; typed?: string } = {},
): { status: number | null; stdout: string; stderr: string } {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    NO_COLOR: '1',
    OPENA2A_TELEMETRY: 'off',
    HOME: tempDir('hma-init-mcp-home-'),
  };
  delete env.CI;
  delete env.HMA_CLI_PREFIX;
  const r = spawnSync(
    process.execPath,
    [...(opts.terminal ? ['--require', TTY_PRELOAD] : []), BUILT_CLI, ...args],
    // Standard input is a pipe either way; `terminal` only changes what the
    // CLI is told it is. `typed` is what a person would have entered.
    { encoding: 'utf8', timeout: 120_000, cwd: opts.cwd, env, input: opts.typed ?? '' },
  );
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

/** Every file under `dir`, relative, forward-slashed, sorted. */
function filesUnder(dir: string, rel = ''): string[] {
  return readdirSync(path.join(dir, rel), { withFileTypes: true })
    .flatMap((e) => (e.isDirectory() ? filesUnder(dir, `${rel}${e.name}/`) : [`${rel}${e.name}`]))
    .sort();
}

describe('init-mcp in an empty folder, with no option and no terminal', { timeout: 300_000 }, () => {
  it('exits non-zero and writes no file', () => {
    const dir = tempDir('hma-init-mcp-empty-');

    const r = run(['init-mcp'], { cwd: dir });

    expect(r.status, r.stdout + r.stderr).toBe(1);
    expect(readdirSync(dir)).toEqual([]);
    for (const line of ['Detected:', 'Selected:', 'Added', 'Updated', 'Roots it may read:']) {
      expect(r.stdout + r.stderr).not.toContain(line);
    }
  });

  it('prints every supported client, the file it would write, and the option that picks it', () => {
    const dir = tempDir('hma-init-mcp-empty-');

    const r = run(['init-mcp', dir]);

    expect(r.status, r.stdout + r.stderr).toBe(1);
    expect(r.stderr).toContain('No supported MCP client was detected');
    expect(r.stderr).toContain('No file was written.');
    expect(MCP_CLIENT_TARGETS.length).toBeGreaterThan(0);
    for (const client of supportedMcpClients()) {
      const row = r.stderr.split('\n').find((l) => l.includes(client.name));
      expect(row, `${client.name} is not listed:\n${r.stderr}`).toBeDefined();
      expect(row).toContain(`--tool ${client.toolOption}`);
      expect(row).toContain(client.configPath);
    }
    expect(r.stderr).toContain('-t, --tool <name>');
    expect(readdirSync(dir)).toEqual([]);
  });

  it('--ci on a terminal is not asked either: same refusal, no file', () => {
    const dir = tempDir('hma-init-mcp-empty-');

    const r = run(['--ci', 'init-mcp', dir], { terminal: true, typed: '1\n' });

    expect(r.status, r.stdout + r.stderr).toBe(1);
    expect(r.stdout).not.toContain('Which client?');
    expect(readdirSync(dir)).toEqual([]);
  });
});

describe('init-mcp in an empty folder, on a terminal', { timeout: 300_000 }, () => {
  it('asks which client, and writes only the file of the one chosen by number', () => {
    const dir = tempDir('hma-init-mcp-ask-');

    const r = run(['init-mcp', dir], { terminal: true, typed: '2\n' });

    expect(r.status, r.stdout + r.stderr).toBe(0);
    expect(r.stdout).toContain('Which client?');
    for (const client of supportedMcpClients()) expect(r.stdout).toContain(client.name);
    const chosen = supportedMcpClients()[1];
    expect(r.stdout).toContain(`Selected: ${chosen.name}`);
    expect(filesUnder(dir)).toEqual([chosen.configPath]);
  });

  it('a client chosen by name is written the same way', () => {
    const dir = tempDir('hma-init-mcp-ask-');

    const r = run(['init-mcp', dir], { terminal: true, typed: 'vscode\n' });

    expect(r.status, r.stdout + r.stderr).toBe(0);
    expect(r.stdout).toContain('Selected: VS Code');
    expect(filesUnder(dir)).toEqual(['.vscode/mcp.json']);
  });

  it.each([
    ['no answer', ''],
    ['an empty line', '\n'],
    ['a number past the list', '9\n'],
    ['a name no client has', 'emacs\n'],
  ])('%s selects nothing: non-zero exit and no file', (_label, typed) => {
    const dir = tempDir('hma-init-mcp-ask-');

    const r = run(['init-mcp', dir], { terminal: true, typed });

    expect(r.status, r.stdout + r.stderr).toBe(1);
    expect(r.stderr).toContain('No file was written.');
    expect(readdirSync(dir)).toEqual([]);
  });
});

describe('init-mcp with a client named or detected is unchanged', { timeout: 300_000 }, () => {
  it('--tool claude in an empty folder writes the same bytes as before, exit 0', () => {
    const dir = tempDir('hma-init-mcp-tool-');

    const r = run(['init-mcp', dir, '--tool', 'claude']);

    expect(r.status, r.stdout + r.stderr).toBe(0);
    expect(r.stdout).toContain('Detected: Claude Code');
    expect(r.stdout).toContain('Added HackMyAgent MCP server to .mcp.json');
    expect(filesUnder(dir)).toEqual(['.mcp.json']);
    // The bytes the command wrote for this invocation before this change,
    // spelled out rather than rebuilt through the code under test.
    const root = path.resolve(dir);
    expect(readFileSync(path.join(dir, '.mcp.json'), 'utf-8')).toBe(
      [
        '{',
        '  "mcpServers": {',
        '    "hackmyagent": {',
        '      "command": "npx",',
        '      "args": [',
        '        "-y",',
        '        "hackmyagent",',
        '        "mcp-serve",',
        '        "--root",',
        `        ${JSON.stringify(root)}`,
        '      ],',
        `      "cwd": ${JSON.stringify(root)}`,
        '    }',
        '  }',
        '}',
        '',
      ].join('\n'),
    );
  });

  it('a folder that shows a client is configured for it with no option and no terminal', () => {
    const dir = tempDir('hma-init-mcp-detected-');
    mkdirSync(path.join(dir, '.cursor'));

    const r = run(['init-mcp', dir]);

    expect(r.status, r.stdout + r.stderr).toBe(0);
    expect(r.stdout).toContain('Detected: Cursor');
    expect(filesUnder(dir)).toEqual(['.cursor/mcp.json']);
  });
});

describe('the supported-client list and the choice made from it', () => {
  it('lists every client target, in the table order', () => {
    expect(supportedMcpClients().map((c) => [c.name, c.configPath])).toEqual(
      MCP_CLIENT_TARGETS.map((t) => [t.name, t.configPath]),
    );
  });

  it('every --tool value the refusal prints selects the client it is printed beside', () => {
    for (const client of supportedMcpClients()) {
      const dir = tempDir('hma-init-mcp-spelling-');

      const result = initMcp(dir, client.toolOption);

      expect(result.tool).toBe(client.name);
      expect(result.configPath).toBe(client.configPath);
    }
  });

  it('with no tool and nothing detected, initMcp throws before it creates anything', () => {
    const dir = tempDir('hma-init-mcp-throw-');

    expect(() => initMcp(dir)).toThrow(NoClientDetectedError);
    expect(readdirSync(dir)).toEqual([]);
    expect(existsSync(path.join(dir, '.mcp.json'))).toBe(false);
  });

  it('an answer is a number in the list, a --tool value or a whole name, and anything else is no client', () => {
    const clients = supportedMcpClients();

    clients.forEach((client, i) => {
      expect(mcpClientFromAnswer(String(i + 1))).toEqual(client);
      expect(mcpClientFromAnswer(` ${client.toolOption}\n`)).toEqual(client);
      expect(mcpClientFromAnswer(client.name)).toEqual(client);
    });
    // A part of a name is not a choice: `--tool` matches loosely, a prompt does not.
    for (const none of ['', '   ', '0', String(clients.length + 1), '-1', '1.5', 'emacs', 'c', 'code']) {
      expect(mcpClientFromAnswer(none), JSON.stringify(none)).toBeNull();
    }
  });
});
