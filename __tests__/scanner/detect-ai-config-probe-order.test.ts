/**
 * `detect` probes a project's AI config files in the order it always has.
 *
 * The credential finding and the broad-permission finding each cite the first
 * config file that carries one: its file, its line and its Verify command.
 * The order the files are probed in is therefore part of what the run
 * reports. The files of the assistants `detect` knew before the assistant
 * table come first, in the order of the earlier list (Cursor, Claude Code,
 * GitHub Copilot, Windsurf, Aider, Continue); the files the table adds come
 * after them.
 *
 * WHAT THIS PINS:
 *   1. the order of the files `scanAiConfigs` returns for a project that
 *      holds every one of the earlier list;
 *   2. with a credential in both a Cursor file and a Claude Code file, the
 *      credential finding's Verify command cites the Cursor file;
 *   3. with a broad grant in both, the permission finding's note and Verify
 *      command cite the Cursor file;
 *   4. the order list holds every record of the assistant table once.
 *
 * HERMETICITY: as in detect-workspace.test.ts, a planted `ps` on PATH supplies
 * the process list and HOME is an empty directory.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import { chmodSync, mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { ASSISTANTS, ASSISTANTS_IN_CONFIG_PROBE_ORDER } from '../../src/assistants';
import { scanAiConfigs } from '../../src/scanner/detect';

/** Shaped like the real thing, obviously not real. */
const FAKE_ANTHROPIC = ['sk', '-ant-api03-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE'].join('');

/** The list `detect` had before the assistant table, in its order. */
const EARLIER_ORDER = [
  '.cursorrules', '.cursor/config.json', '.cursor/rules',
  '.claude/settings.json', '.claude/settings.local.json', 'CLAUDE.md',
  '.github/copilot-instructions.md', '.copilot',
  '.windsurfrules', '.windsurf/config.json',
  '.aider.conf.yml', '.aiderignore',
  '.continue/config.json', '.continuerules',
];
const FRAMEWORK_FILES = ['langchain.config.js', 'langchain.config.ts', '.env.ai', 'ai.config.json', 'ai.config.yml'];

function write(root: string, rel: string, content: string): void {
  const full = path.join(root, rel);
  mkdirSync(path.dirname(full), { recursive: true });
  writeFileSync(full, content);
}

let fakeBin: string;
let emptyHome: string;

type Finding = { severity: string; title: string; verify?: string; remediationNote?: string };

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

beforeAll(() => {
  assertDistFresh();
  emptyHome = tempDir('hma-detect-config-order-home-');
  fakeBin = tempDir('hma-detect-config-order-bin-');
  const ps = path.join(fakeBin, 'ps');
  writeFileSync(
    ps,
    '#!/bin/sh\n'
    + "printf '%s\\n' 'USER PID %CPU %MEM VSZ RSS TT STAT STARTED TIME COMMAND'\n",
  );
  chmodSync(ps, 0o755);
}, 120_000);

describe('detect probes AI config files in the order of its earlier list', () => {
  it('a project holding every file of the earlier list reports them in that order, then the added ones', () => {
    const dir = tempDir('hma-detect-config-order-');
    for (const file of [...EARLIER_ORDER, ...FRAMEWORK_FILES, '.clinerules']) {
      if (file === '.cursor/rules' || file === '.copilot') mkdirSync(path.join(dir, file), { recursive: true });
      else write(dir, file, '# notes\n');
    }

    const files = scanAiConfigs(dir).map((c) => c.file);

    expect(files.slice(0, EARLIER_ORDER.length)).toEqual(EARLIER_ORDER);
    expect(files.slice(-FRAMEWORK_FILES.length)).toEqual(FRAMEWORK_FILES);
    expect([...files].sort()).toEqual([...EARLIER_ORDER, ...FRAMEWORK_FILES, '.clinerules'].sort());
  });

  it('a credential in a Cursor file and in a Claude Code file: the finding cites the Cursor file', () => {
    const dir = tempDir('hma-detect-config-order-');
    write(dir, '.cursorrules', `Use the staging key.\nAPI_KEY=${FAKE_ANTHROPIC}\n`);
    write(dir, '.claude/settings.json', JSON.stringify({ env: { ANTHROPIC_API_KEY: FAKE_ANTHROPIC } }, null, 2));

    const critical = scanAiConfigs(dir).filter((c) => c.risk === 'critical');
    expect(critical.map((c) => c.file)).toEqual(['.cursorrules', '.claude/settings.json']);

    const finding = findings(dir).find((f) => f.title === 'AI config files contain credential references');
    expect(finding?.severity).toBe('critical');
    expect(finding?.verify).toBe("sed -n '2p' .cursorrules");
  });

  it('a broad grant in a Cursor file and in a Claude Code file: the finding cites the Cursor file', () => {
    const dir = tempDir('hma-detect-config-order-');
    write(dir, '.cursorrules', 'Be brief.\nYou have full access.\n');
    write(dir, '.claude/settings.json', '{"permissions":{"allow":["Bash(*)"]}}');

    const high = scanAiConfigs(dir).filter((c) => c.risk === 'high');
    expect(high.map((c) => c.file)).toEqual(['.cursorrules', '.claude/settings.json']);

    const finding = findings(dir).find((f) => f.title === 'AI config files grant broad permissions');
    expect(finding?.severity).toBe('high');
    expect(finding?.remediationNote).toContain('Narrow .cursorrules:2');
    expect(finding?.verify).toBe("sed -n '2p' .cursorrules");
  });

  it('the order list holds every record of the assistant table once', () => {
    expect(ASSISTANTS_IN_CONFIG_PROBE_ORDER).toHaveLength(ASSISTANTS.length);
    expect(new Set(ASSISTANTS_IN_CONFIG_PROBE_ORDER).size).toBe(ASSISTANTS.length);
    for (const a of ASSISTANTS) expect(ASSISTANTS_IN_CONFIG_PROBE_ORDER).toContain(a);
  });
});
