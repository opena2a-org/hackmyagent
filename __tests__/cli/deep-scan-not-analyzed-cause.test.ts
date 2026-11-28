/**
 * #918 — the text report shows where and why for a `SEM-LLM-NOT-ANALYZED`
 * record, and a failed call is reported without its raw error text.
 *
 * The finding block printed the record's name, its location and its fix. The
 * cause lived only on `message`, which the text report does not print, so the
 * reader saw "Deep analysis did not run" over a location of `.` and was never
 * told why. The provider's error body, meanwhile, reached stderr and the
 * record's message verbatim, newlines and escape sequences included.
 *
 * Spawned, because the claim is about what the text report prints.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, rmSync } from 'node:fs';
import path from 'node:path';
import { assertDistFreshIfPresent } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { SHAPE_FIXTURES } from '../helpers/credential-shape-fixtures';

const CLI = path.join(__dirname, '..', '..', 'dist', 'cli.js');
const PRELOAD = path.join(__dirname, '..', 'fixtures', 'provider-error-preload.cjs');

const KEY = SHAPE_FIXTURES['anthropic-key'].sample;
const ESC = '\u001b';
const HOSTILE_BODY = `invalid x-api-key ${KEY}\n${ESC}[31mred${ESC}[0m second line of the body`;

/** A file Layer 3 sends, that no other check flags at critical or high. */
const MCP_CONFIG = `{\n  "mcpServers": { "docs": { "command": "node", "args": ["docs.js"] } }\n}\n`;

interface Run { code: number; stdout: string; stderr: string }

function runSecure(args: string[], env: Record<string, string> = {}): Run {
  const fixture = tempDir('hma-918-cause-');
  const dir = path.join(fixture, 'tree');
  mkdirSync(dir);
  try {
    writeFileSync(path.join(dir, 'mcp.json'), MCP_CONFIG);
    const { ANTHROPIC_API_KEY: _key, NODE_OPTIONS: _opts, ...base } = process.env;
    const res = spawnSync(process.execPath, [CLI, 'secure', '.', ...args], {
      cwd: dir,
      encoding: 'utf8',
      env: { ...base, NO_COLOR: '1', OPENA2A_HOME: path.join(fixture, 'opena2a-home'), ...env },
    });
    return { code: res.status ?? -1, stdout: res.stdout ?? '', stderr: res.stderr ?? '' };
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
}

/** The finding block whose header names `title`, up to the next blank line. */
function findingBlock(stdout: string, title: string): string {
  const lines = stdout.split('\n');
  const start = lines.findIndex((l) => l.includes(`MEDIUM  ${title}`));
  expect(start, `no finding block titled "${title}" in the text report`).toBeGreaterThanOrEqual(0);
  const end = lines.findIndex((l, i) => i > start && l.trim() === '');
  return lines.slice(start, end === -1 ? undefined : end).join('\n');
}

beforeAll(assertDistFreshIfPresent);

beforeAll(() => {
  if (!existsSync(CLI)) throw new Error('dist/cli.js missing — run `npm run build`');
});

describe('#918 the text report names the cause and the location', () => {
  it('no key: the run-level record says why and what `.` stands for', () => {
    const run = runSecure(['--deep']);
    const block = findingBlock(run.stdout, 'Deep analysis did not run');
    expect(block).toContain('Cause: ANTHROPIC_API_KEY is not set.');
    expect(block).toContain('Location: the whole scan target — 1 file it would have analyzed was not analyzed.');
    expect(run.code).toBe(2);
  });

  it('the provider refuses the call: the per-file record says why, as a fixed phrase', () => {
    const run = runSecure(['--deep'], {
      ANTHROPIC_API_KEY: 'stub-key-never-used-the-preload-answers',
      NODE_OPTIONS: `--require ${PRELOAD}`,
      HMA_STUB_PROVIDER_STATUS: '401',
      HMA_STUB_PROVIDER_BODY: HOSTILE_BODY,
    });
    const block = findingBlock(run.stdout, 'Deep analysis did not complete for this file');
    expect(block).toContain('mcp.json');
    expect(block).toContain('Cause: the analysis call failed: the provider did not accept the API key (HTTP 401).');
    expect(run.stderr).toContain('error: the provider did not accept the API key (HTTP 401)');
    expect(run.code).toBe(2);
  });
});

describe('#918 a failed call is reported without its raw error text', () => {
  it('neither the text report nor --json carries the provider body', () => {
    const env = {
      ANTHROPIC_API_KEY: 'stub-key-never-used-the-preload-answers',
      NODE_OPTIONS: `--require ${PRELOAD}`,
      HMA_STUB_PROVIDER_STATUS: '500',
      HMA_STUB_PROVIDER_BODY: HOSTILE_BODY,
    };
    const text = runSecure(['--deep'], env);
    const json = runSecure(['--deep', '--json'], env);
    // Non-vacuity: the call was made and failed in both runs.
    expect(text.stdout).toContain('the provider had a server error (HTTP 500)');
    const payload = JSON.parse(json.stdout.slice(json.stdout.indexOf('{')));
    const records = (payload.findings ?? []).filter((f: any) => f.checkId === 'SEM-LLM-NOT-ANALYZED');
    expect(records).toHaveLength(1);
    expect(records[0].message).toContain('the provider had a server error (HTTP 500)');
    for (const out of [text.stdout, text.stderr, json.stdout, json.stderr]) {
      expect(out).not.toContain(KEY);
      expect(out).not.toContain('second line of the body');
      expect(out).not.toContain(`${ESC}[31m`);
    }
  });
});
