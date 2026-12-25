/**
 * `hackmyagent verdict <checkId> <real|noise> --report <file>` keeps the
 * user's own verdict on a finding in a local file and sends nothing.
 *
 * Each cell spawns the built CLI on a fixture report with a throwaway HOME,
 * with usage telemetry turned on for the run and its endpoint pinned to a
 * port nothing listens on. __tests__/helpers/net-recorder.cjs is preloaded,
 * so every request the process attempts would be written to a marker file,
 * and `OPENA2A_TELEMETRY_DEBUG=print` would echo every usage event to stderr.
 *
 * What is pinned:
 *   - one run appends one row to <HOME>/.opena2a/hma-finding-verdicts.jsonl
 *     with exactly these fields: check id, severity, content hash, the
 *     classifier's class and confidence when the report carries them, the
 *     verdict, tool version, time;
 *   - the row and the run's output hold no path and no content of the
 *     finding;
 *   - the file is 0600;
 *   - the run attempts no request and posts no usage event;
 *   - a run that records nothing leaves no row.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const NET_RECORDER = path.resolve(__dirname, '..', 'helpers', 'net-recorder.cjs');
const DEAD_ENDPOINT = 'http://127.0.0.1:9';
const FILE_NAME = 'hma-finding-verdicts.jsonl';

// Strings that stand only in the fixture's path, message and file content.
const PATH_CANARY = 'canary-dir-7f3a';
const CONTENT_CANARY = 'canary-content-91bc';
const FIXTURE_FILE = `${PATH_CANARY}/mcp.json`;
const FIXTURE_BYTES = `{\n  "env": { "API_KEY": "${CONTENT_CANARY}" }\n}\n`;

const classified = {
  checkId: 'CRED-001',
  name: 'Exposed Credential',
  description: `key found in plaintext: ${CONTENT_CANARY}`,
  category: 'credentials',
  severity: 'critical',
  passed: false,
  message: `key ${CONTENT_CANARY}`,
  file: FIXTURE_FILE,
  line: 2,
  fixable: true,
  nanomindIntent: { classification: 'malicious', confidence: 0.97, modelVersion: 'fixture-model-v1' },
  redactionStatus: 'clean',
  redactedShapes: [],
};
const unclassified = {
  checkId: 'MCP-002',
  name: 'Fixture finding with no class',
  category: 'mcp',
  severity: 'high',
  passed: false,
  message: 'no class on this one',
  file: FIXTURE_FILE,
  line: 1,
  fixable: false,
  redactionStatus: 'clean',
  redactedShapes: [],
};
const absent = {
  checkId: 'GIT-001',
  name: 'Fixture finding about a file that is not there',
  category: 'git',
  severity: 'low',
  passed: false,
  message: 'no ignore file',
  file: '.gitignore',
  fixable: true,
  redactionStatus: 'clean',
  redactedShapes: [],
};
const twice = [
  { ...unclassified, checkId: 'TOOL-001', severity: 'medium', line: 4 },
  { ...unclassified, checkId: 'TOOL-001', severity: 'high', line: 9 },
];

interface Fixture { home: string; target: string; report: string; verdicts: string; net: string; cwd: string }

function fixture(): Fixture {
  const home = tempDir('hma-verdict-home-');
  const target = tempDir('hma-verdict-target-');
  const scratch = tempDir('hma-verdict-scratch-');
  fs.mkdirSync(path.join(target, PATH_CANARY));
  fs.writeFileSync(path.join(target, FIXTURE_FILE), FIXTURE_BYTES);
  const report = path.join(scratch, 'report.json');
  fs.writeFileSync(report, JSON.stringify({
    hackmyagentVersion: '0.0.0-fixture',
    findings: [classified, unclassified, absent, ...twice],
  }, null, 2));
  return {
    home,
    target,
    report,
    verdicts: path.join(home, '.opena2a', FILE_NAME),
    net: path.join(scratch, 'requests.txt'),
    cwd: scratch,
  };
}

interface Run { status: number | null; stdout: string; stderr: string; requests: string[]; events: string[] }

function verdict(f: Fixture, args: string[]): Run {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    NO_COLOR: '1',
    HOME: f.home,
    USERPROFILE: f.home,
    // On for the run: under a test runner the CLI starts with usage telemetry
    // off, and these cells count the events and the requests.
    OPENA2A_TELEMETRY: 'on',
    OPENA2A_TELEMETRY_DEBUG: 'print',
    OPENA2A_TELEMETRY_URL: DEAD_ENDPOINT,
    HMA_TEST_NET_MARKER: f.net,
  };
  delete env.OPENA2A_HOME;
  const r = spawnSync(process.execPath, ['--require', NET_RECORDER, CLI, 'verdict', ...args], {
    cwd: f.cwd,
    encoding: 'utf-8',
    timeout: 120_000,
    env,
  });
  const stderr = r.stderr ?? '';
  return {
    status: r.status,
    stdout: r.stdout ?? '',
    stderr,
    requests: fs.existsSync(f.net) ? fs.readFileSync(f.net, 'utf-8').split('\n').filter((l) => l.length > 0) : [],
    events: stderr.split('\n').filter((l) => l.includes('[opena2a:telemetry]')),
  };
}

const rowsOf = (p: string): Array<Record<string, unknown>> =>
  fs.readFileSync(p, 'utf-8').split('\n').filter((l) => l.length > 0).map((l) => JSON.parse(l));
const modeOf = (p: string): string => (fs.statSync(p).mode & 0o777).toString(8);
const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex');

/** The version the built CLI gives itself: the first line of `--version` is `hackmyagent <version>`. */
function builtVersion(): string {
  const r = spawnSync(process.execPath, [CLI, '--version'], {
    encoding: 'utf-8',
    timeout: 120_000,
    env: { ...process.env, NO_COLOR: '1', HOME: tempDir('hma-verdict-home-') },
  });
  const first = (r.stdout ?? '').split('\n')[0];
  expect(first).toMatch(/^hackmyagent \d+\.\d+\.\d+/);
  return first.slice('hackmyagent '.length);
}

describe('verdict keeps the user\'s verdict on a finding in a local file', { timeout: 300_000 }, () => {
  beforeAll(assertDistFresh);

  it('one run on a fixture finding leaves one row with exactly the fields of a verdict', () => {
    const f = fixture();
    const before = Date.now();
    const r = verdict(f, ['CRED-001', 'noise', '--report', f.report, '--directory', f.target]);
    const after = Date.now();

    expect(r.status, r.stderr).toBe(0);
    const rows = rowsOf(f.verdicts);
    expect(rows).toHaveLength(1);
    const [row] = rows;
    expect(Object.keys(row)).toEqual([
      'checkId', 'severity', 'contentHash', 'modelClass', 'modelConfidence', 'verdict', 'toolVersion', 'time',
    ]);
    const { time, ...fixed } = row;
    expect(fixed).toStrictEqual({
      checkId: 'CRED-001',
      severity: 'critical',
      contentHash: sha256(FIXTURE_BYTES),
      modelClass: 'malicious',
      modelConfidence: 0.97,
      verdict: 'noise',
      toolVersion: builtVersion(),
    });
    expect(typeof time).toBe('string');
    expect(new Date(time as string).toISOString()).toBe(time);
    expect(Date.parse(time as string)).toBeGreaterThanOrEqual(before);
    expect(Date.parse(time as string)).toBeLessThanOrEqual(after);
  });

  it('a finding with no class in the report gives a row with no class and no confidence', () => {
    const f = fixture();
    const r = verdict(f, ['MCP-002', 'real', '--report', f.report, '--directory', f.target]);

    expect(r.status, r.stderr).toBe(0);
    const rows = rowsOf(f.verdicts);
    expect(rows).toHaveLength(1);
    expect(Object.keys(rows[0])).toEqual(['checkId', 'severity', 'contentHash', 'verdict', 'toolVersion', 'time']);
    expect(rows[0]).toMatchObject({ checkId: 'MCP-002', severity: 'high', contentHash: sha256(FIXTURE_BYTES), verdict: 'real' });
  });

  it('the row and the output hold no path and no content of the finding', () => {
    const f = fixture();
    const r = verdict(f, ['CRED-001', 'real', '--report', f.report, '--directory', f.target]);

    expect(r.status, r.stderr).toBe(0);
    for (const [where, text] of [['row', fs.readFileSync(f.verdicts, 'utf-8')], ['stdout', r.stdout], ['stderr', r.stderr]]) {
      expect(text, where).not.toContain(PATH_CANARY);
      expect(text, where).not.toContain(CONTENT_CANARY);
      expect(text, where).not.toContain('mcp.json');
    }
    expect(fs.readFileSync(f.verdicts, 'utf-8')).not.toContain(f.target);
  });

  it('the file is readable and writable by its owner only', () => {
    const f = fixture();
    const r = verdict(f, ['CRED-001', 'real', '--report', f.report, '--directory', f.target]);

    expect(r.status, r.stderr).toBe(0);
    expect(modeOf(f.verdicts)).toBe('600');
    expect(modeOf(path.dirname(f.verdicts))).toBe('700');
  });

  it('a second verdict is a second row after the first', () => {
    const f = fixture();
    expect(verdict(f, ['CRED-001', 'real', '--report', f.report, '--directory', f.target]).status).toBe(0);
    expect(verdict(f, ['MCP-002', 'noise', '--report', f.report, '--directory', f.target]).status).toBe(0);

    expect(rowsOf(f.verdicts).map((row) => [row.checkId, row.verdict])).toEqual([
      ['CRED-001', 'real'],
      ['MCP-002', 'noise'],
    ]);
  });

  it('the run attempts no request and posts no usage event, with usage telemetry on', () => {
    const f = fixture();
    const r = verdict(f, ['CRED-001', 'real', '--report', f.report, '--directory', f.target]);

    expect(r.status, r.stderr).toBe(0);
    expect(rowsOf(f.verdicts)).toHaveLength(1);
    expect(r.requests).toEqual([]);
    expect(r.events).toEqual([]);
    expect(r.stdout).toContain('Nothing was sent');
  });

  it('a finding on several lines of the report is picked with --line', () => {
    const f = fixture();
    const unpicked = verdict(f, ['TOOL-001', 'real', '--report', f.report, '--directory', f.target]);
    expect(unpicked.status).toBe(1);
    expect(unpicked.stderr).toContain('2 findings in the report have check ID TOOL-001');
    expect(fs.existsSync(f.verdicts)).toBe(false);

    const picked = verdict(f, ['TOOL-001', 'real', '--report', f.report, '--directory', f.target, '--line', '9']);
    expect(picked.status, picked.stderr).toBe(0);
    expect(rowsOf(f.verdicts)).toMatchObject([{ checkId: 'TOOL-001', severity: 'high', verdict: 'real' }]);
  });

  it('a finding whose file is not there is recorded only with --no-hash, and then with no content hash', () => {
    const f = fixture();
    const refused = verdict(f, ['GIT-001', 'noise', '--report', f.report, '--directory', f.target]);
    expect(refused.status).toBe(1);
    expect(refused.stderr).toContain('Nothing was recorded');
    expect(refused.stderr).toContain('--no-hash');
    expect(fs.existsSync(f.verdicts)).toBe(false);

    const recorded = verdict(f, ['GIT-001', 'noise', '--report', f.report, '--directory', f.target, '--no-hash']);
    expect(recorded.status, recorded.stderr).toBe(0);
    const rows = rowsOf(f.verdicts);
    expect(rows).toHaveLength(1);
    expect(Object.keys(rows[0])).toEqual(['checkId', 'severity', 'contentHash', 'verdict', 'toolVersion', 'time']);
    expect(rows[0]).toMatchObject({ checkId: 'GIT-001', severity: 'low', contentHash: null, verdict: 'noise' });
  });

  it.each([
    ['a verdict that is neither real nor noise', (f: Fixture) => ['CRED-001', 'maybe', '--report', f.report, '--directory', f.target], 64],
    ['a check id the report does not hold', (f: Fixture) => ['NOPE-001', 'real', '--report', f.report, '--directory', f.target], 1],
    ['a report that is not there', (f: Fixture) => ['CRED-001', 'real', '--report', path.join(f.cwd, 'missing.json'), '--directory', f.target], 1],
    ['a report that is not a JSON report', (f: Fixture) => ['CRED-001', 'real', '--report', path.join(f.target, FIXTURE_FILE), '--directory', f.target], 1],
    ['a directory that does not hold the finding\'s file', (f: Fixture) => ['CRED-001', 'real', '--report', f.report, '--directory', f.cwd], 1],
    ['no report', (f: Fixture) => ['CRED-001', 'real', '--directory', f.target], 64],
  ])('%s records nothing and sends nothing', (_what, args, code) => {
    const f = fixture();
    const r = verdict(f, args(f));

    expect(r.status, r.stderr).toBe(code);
    expect(r.stdout).toBe('');
    expect(fs.existsSync(f.verdicts)).toBe(false);
    expect(r.requests).toEqual([]);
    expect(r.events).toEqual([]);
  });
});
