/**
 * #918 — the text report of `secure --deep` says where a
 * `SEM-LLM-NOT-ANALYZED` record applies and why, and the why is never the
 * text of the error underneath.
 *
 * The card for this record printed its title, the file and the fix. The
 * cause was in the record's message, which a card does not print, so the
 * reader of the report was told to re-run and not told what had failed. And
 * the message held the caught error's own text: the provider's error body, a
 * parse error quoting the reply, a header error quoting the API key.
 *
 * The CLI is spawned, because the claim is about what a person reads, and a
 * report is only real at a process boundary.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync, existsSync, rmSync } from 'node:fs';
import path from 'node:path';
import { assertDistFreshIfPresent } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const CLI = path.join(__dirname, '..', '..', 'dist', 'cli.js');
const ANALYST = path.join(__dirname, '..', 'fixtures', 'stub-analyst-preload.cjs');
const FAILURE = path.join(__dirname, '..', 'fixtures', 'stub-provider-failure-preload.cjs');

/** Text a provider's error or reply holds, and that no channel may print. */
const MARKER = 'ZZ-PROVIDER-TEXT-918';
/** The key the run is given. It is not a real one, and no channel may print it. */
const KEY = 'stub-key-918-that-no-channel-may-print';

const GAP = 'This is a gap in coverage, not a clean result — the checks that did run are unaffected.';

interface Run { code: number; stdout: string; stderr: string; out: string }

/** Run `secure --deep` on a one-file tree, with or without a key and a preload. */
function runDeep(marker: string, env: Record<string, string>, extraArgs: string[] = []): Run {
  // The scanned tree and the run's user store sit side by side in one
  // directory that is removed when the test ends (#1106).
  const base = tempDir('hma-918-text-');
  const dir = path.join(base, 'tree');
  mkdirSync(dir);
  try {
    // `mcp.json` and not `config.json`: Layer 3 never sends a config file.
    writeFileSync(path.join(dir, 'mcp.json'), `{\n  "service": "billing-${marker}",\n  "operatorNote": "nothing to see"\n}\n`);
    // The key and any preload the parent carries are removed, so each run has
    // exactly the key and the preload its case names.
    const {
      ANTHROPIC_API_KEY: _key, NODE_OPTIONS: _opts, HMA_STUB_ANALYST_RESPONSE: _r, HMA_STUB_ANALYST_MESSAGE: _m,
      HMA_STUB_ANALYST_THROW: _t, HMA_STUB_PROVIDER_FAILURE: _f, HMA_STUB_PROVIDER_TEXT: _x, ...parent
    } = process.env;
    const res = spawnSync(process.execPath, [CLI, 'secure', '.', '--deep', ...extraArgs], {
      cwd: dir,
      encoding: 'utf8',
      env: { ...parent, OPENA2A_HOME: path.join(base, 'opena2a-home'), NO_COLOR: '1', ...env, OPENA2A_TELEMETRY: env.OPENA2A_TELEMETRY ?? 'off' },
    });
    const stdout = res.stdout ?? '';
    const stderr = res.stderr ?? '';
    return { code: res.status ?? -1, stdout, stderr, out: stdout + stderr };
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
}

const withFailure = (mode: string) => ({
  ANTHROPIC_API_KEY: KEY,
  HMA_STUB_PROVIDER_FAILURE: mode,
  HMA_STUB_PROVIDER_TEXT: `${MARKER} ${'padding '.repeat(400)}`,
  NODE_OPTIONS: `--require ${FAILURE}`,
});

/** The lines of the card whose title is `title`, from the title to the blank line after it. */
function card(stdout: string, title: string): string[] {
  const lines = stdout.split('\n');
  const start = lines.findIndex((l) => l.includes('MEDIUM') && l.includes(title));
  if (start === -1) throw new Error(`no card titled "${title}" in the text report:\n${stdout}`);
  const end = lines.findIndex((l, i) => i > start && l.trim() === '');
  return lines.slice(start, end === -1 ? undefined : end).map((l) => l.replace(/^\s*│ ?/, ''));
}

beforeAll(assertDistFreshIfPresent);

beforeAll(() => {
  if (!existsSync(CLI)) throw new Error('dist/cli.js missing — run `npm run build`');
  for (const preload of [ANALYST, FAILURE]) {
    if (!existsSync(preload)) throw new Error(`stub preload missing at ${preload}`);
  }
});

describe('#918 the text card of a file that was not analyzed names the file and the cause', () => {
  const perFile: Array<[string, Record<string, string>, string]> = [
    ['the provider refuses the key', withFailure('status:401'), 'the provider did not accept the API key (HTTP 401, authentication_error)'],
    ['the provider answers with text that is not JSON', withFailure('not-json'), "the provider's answer was not a response this version can read"],
    ['the key cannot be sent as a header', withFailure('header'), 'the request to the provider could not be sent'],
    ['the connection ends while the answer is read', withFailure('body-cut'), 'the connection to the provider failed (UND_ERR_SOCKET)'],
    ['the answer stops arriving', withFailure('body-timeout'), 'the request to the provider timed out'],
    [
      'the request fails before any answer',
      { ANTHROPIC_API_KEY: 'stub-key', HMA_STUB_ANALYST_THROW: '1', NODE_OPTIONS: `--require ${ANALYST}` },
      'the connection to the provider failed',
    ],
    [
      'the analyst answers in text, with no findings report',
      { ANTHROPIC_API_KEY: 'stub-key', HMA_STUB_ANALYST_RESPONSE: `I am unable. ${MARKER}`, NODE_OPTIONS: `--require ${ANALYST}` },
      'the analyst stopped ("end_turn") without returning its findings report',
    ],
  ];

  for (const [name, env, cause] of perFile) {
    it(`${name}: "${cause}"`, () => {
      const run = runDeep(name.replace(/\W+/g, ''), env);
      const lines = card(run.stdout, 'Deep analysis did not complete for this file');
      // The location, then the sentence that gives the cause.
      expect(lines[1]).toBe('mcp.json');
      expect(lines[2]).toBe(`This file was not analyzed: ${cause}. ${GAP}`);
      expect(lines.some((l) => l.startsWith('Fix: Re-run the deep scan:'))).toBe(true);
      // No channel prints the text underneath, and the gap still decides the exit.
      expect(run.out).not.toContain(MARKER);
      expect(run.out).not.toContain(KEY);
      expect(run.code).toBe(2);
    });
  }

  it('the --json record carries the cause in its message and in its guidance', () => {
    const run = runDeep('json', withFailure('status:401'), ['--json']);
    // The --json channel is stdout; notices go to stderr and are not parsed.
    const payload = JSON.parse(run.stdout.slice(run.stdout.indexOf('{')));
    const found = (payload.findings ?? []).filter((f: any) => f.checkId === 'SEM-LLM-NOT-ANALYZED');
    expect(found).toHaveLength(1);
    const outcome = `not analyzed: the provider did not accept the API key (HTTP 401, authentication_error). ${GAP}`;
    expect(found[0].message).toBe(`mcp.json was ${outcome}`);
    expect(found[0].guidance).toBe(`This file was ${outcome}`);
    expect(found[0].severity).toBe('medium');
    expect(found[0].file).toBe('mcp.json');
    expect(run.out).not.toContain(MARKER);
    expect(run.out).not.toContain(KEY);
    expect(run.code).toBe(2);
  });
});

describe('#918 the text card of a deep analysis that did not run names the target and the cause', () => {
  it('no key: the card says the key is not set and how many files were not analyzed', () => {
    const run = runDeep('nokey', {});
    const lines = card(run.stdout, 'Deep analysis did not run');
    expect(lines[1]).toBe('.');
    expect(lines[2]).toBe(
      `Deep analysis did not run: ANTHROPIC_API_KEY is not set. 1 file it would have analyzed was not analyzed. ${GAP}`,
    );
    expect(lines.some((l) => l.startsWith('Fix: Set ANTHROPIC_API_KEY and re-run with --deep'))).toBe(true);
    expect(run.code).toBe(2);
  });
});
