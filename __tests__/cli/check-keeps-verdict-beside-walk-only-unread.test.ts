/**
 * #588 — `check <dir>` over a tree where no static check reads a file, and a
 * file nothing in the run reads cannot be opened.
 *
 * The tree holds Go sources below the top level, which only the semantic
 * analyzer reads, and `sub/data.bin`, which nothing reads. With `data.bin`
 * readable `check` reports a risk level and its findings. With it at mode 000
 * the file is counted and named, and the risk level and every finding of the
 * readable tree are still reported: exit 1 stays 1 beside a critical finding,
 * and exit 0 becomes 2.
 *
 * A file the run tried to read and could not is the other case and is
 * unchanged: when every such input is unread, the run is not measured. That
 * holds when the read went through another name of the file: with `mcp.json`
 * a link to `sub/data.bin`, a check tries to read the file through the link.
 *
 * Every run is a separate process over a tree nothing writes to, so they are
 * started together.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execFile } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFreshIfPresent, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const SOURCE = 'pkg/main.go';
const UNREADABLE = 'sub/data.bin';
// Assembled here so no scanner of this repository reads it as a key.
const PEM = (edge: string) => ['-----', edge, ' RSA ', 'PRIVATE', ' KEY-----'].join('');
const KEY_SOURCE = [
  'package main',
  '',
  `const key = \`${PEM('BEGIN')}`,
  'MIIEpAIBAAKCAQEA7bq2k1x9vJ8ZQmN3pL5tR2wY6uH4sD0fGcXeVbKjMnOaPqRsTuVw',
  `${PEM('END')}\``,
  '',
  'func main() {}',
  '',
].join('\n');
const PLAIN_SOURCE = 'package main\n\nfunc main() {}\n';

interface Finding { checkId: string; severity?: string; passed?: boolean; file?: string }
interface JsonRun {
  status: number | null;
  measured: boolean;
  risk: string | null;
  coverageMeasured: boolean;
  reason?: string;
  examined: number;
  count: number;
  codes: Record<string, number>;
  findings: string[];
  criticalInSource: boolean;
}
interface TextRun { status: number | null; out: string }

const restore: string[] = [];
const jsonRuns = new Map<string, JsonRun>();
const textRuns = new Map<string, TextRun>();

function lock(file: string): void {
  fs.chmodSync(file, 0o000);
  restore.push(file);
  // The premise of every case below; a user the mode does not deny (root) stops here.
  expect(() => fs.readFileSync(file)).toThrow(/EACCES/);
}

/** Go source below the top level, and a file nothing reads beside it. */
function tree(source: string, unreadable: boolean): string {
  const dir = tempDir('hma-588-walk-only-');
  for (const [rel, text] of [[SOURCE, source], [UNREADABLE, 'ok\n']]) {
    const file = path.join(dir, rel);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, text);
  }
  if (unreadable) lock(path.join(dir, UNREADABLE));
  return dir;
}

/** The only file is one the analyzer would read, and it cannot be read. */
function triedTree(): string {
  const dir = tempDir('hma-588-tried-');
  const file = path.join(dir, SOURCE);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, PLAIN_SOURCE);
  lock(file);
  return dir;
}

/** `sub/data.bin`, which nothing reads by that name, and `mcp.json`, a link to it that a check reads. */
function linkedTree(): string {
  const dir = tempDir('hma-588-linked-');
  const file = path.join(dir, UNREADABLE);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, 'ok\n');
  fs.symlinkSync(UNREADABLE, path.join(dir, 'mcp.json'));
  lock(file);
  return dir;
}

function spawn(dir: string, flags: string[]): Promise<{ status: number | null; stdout: string; stderr: string }> {
  const env = { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: tempDir('hma-home-') };
  return new Promise((resolve) => {
    const child = execFile(
      process.execPath, [CLI, 'check', dir, '--offline', ...flags],
      { env, encoding: 'utf-8', timeout: 240_000, maxBuffer: 64 * 1024 * 1024 },
      (_err, stdout, stderr) => resolve({ status: child.exitCode, stdout, stderr }),
    );
  });
}

async function runJson(dir: string): Promise<JsonRun> {
  const { status, stdout, stderr } = await spawn(dir, ['--json']);
  try {
    const body = JSON.parse(stdout.slice(stdout.indexOf('{')));
    const failing: Finding[] = (body.findings as Finding[]).filter((f) => f.passed !== true);
    return {
      status,
      measured: body.measured,
      risk: body.risk,
      coverageMeasured: body.coverage.measured,
      reason: body.coverage.reason,
      examined: body.coverage.examined,
      count: body.coverage.unreadableInputs.count,
      codes: body.coverage.unreadableInputs.codes,
      findings: failing.map((f) => `${f.checkId} ${f.severity} ${f.file}`).sort(),
      criticalInSource: failing.some((f) => f.severity === 'critical' && f.file === SOURCE),
    };
  } catch (e) {
    throw new Error(`check --json ${dir}: ${String(e)}\n${stdout}\n${stderr}`);
  }
}

async function runText(dir: string): Promise<TextRun> {
  const { status, stdout, stderr } = await spawn(dir, []);
  return { status, out: `${stdout}\n${stderr}` };
}

beforeAll(async () => {
  assertDistFreshIfPresent();
  const trees: [string, string][] = [
    ['key|readable', tree(KEY_SOURCE, false)],
    ['key|locked', tree(KEY_SOURCE, true)],
    ['plain|readable', tree(PLAIN_SOURCE, false)],
    ['plain|locked', tree(PLAIN_SOURCE, true)],
    ['tried|locked', triedTree()],
    ['linked|locked', linkedTree()],
  ];
  await Promise.all(trees.flatMap(([name, dir]) => [
    runJson(dir).then((r) => { jsonRuns.set(name, r); }),
    runText(dir).then((r) => { textRuns.set(name, r); }),
  ]));
}, 240_000);

afterAll(() => {
  for (const file of restore) fs.chmodSync(file, 0o644);
});

const UNREAD_FINDING = `SCAN-UNREAD-001 medium ${UNREADABLE}`;

describe('#588 check beside a critical finding, when no static check read a file', () => {
  it('CONTROL: every file readable — measured, critical, exit 1, an empty record', () => {
    const r = jsonRuns.get('key|readable')!;
    expect(r).toMatchObject({
      status: 1, measured: true, risk: 'critical', coverageMeasured: true, examined: 0,
      count: 0, codes: {}, criticalInSource: true,
    });
    expect(r.findings).not.toContain(UNREAD_FINDING);
  });

  it('data.bin unreadable — still measured, critical, exit 1; the file is counted and named', () => {
    const readable = jsonRuns.get('key|readable')!;
    const locked = jsonRuns.get('key|locked')!;
    expect(locked).toMatchObject({
      status: 1, measured: true, risk: 'critical', coverageMeasured: true, examined: 0,
      count: 1, codes: { EACCES: 1 }, criticalInSource: true,
    });
    expect(locked.reason).toBeUndefined();
    // Every finding of the readable tree, at its severity, plus the unread file's own.
    expect(locked.findings).toEqual([...readable.findings, UNREAD_FINDING].sort());
  });

  it('the text report keeps the critical finding and names the unread file, exit 1', () => {
    const readable = textRuns.get('key|readable')!;
    const locked = textRuns.get('key|locked')!;
    expect(readable.status).toBe(1);
    expect(readable.out).toMatch(/CRITICAL\s+Hardcoded Secret Detected/);
    expect(locked.status).toBe(1);
    expect(locked.out).not.toContain('NOT MEASURED');
    expect(locked.out).toMatch(/CRITICAL\s+Hardcoded Secret Detected/);
    expect(locked.out).toContain(`${SOURCE}:3`);
    expect(locked.out).toContain('1 critical issue found');
    expect(locked.out).toMatch(/Not read\s+sub\/data\.bin\s+\(EACCES\)/);
  });
});

describe('#588 check with no critical or high finding, when no static check read a file', () => {
  it('CONTROL: every file readable — measured, a passing risk level, exit 0', () => {
    const r = jsonRuns.get('plain|readable')!;
    expect(r).toMatchObject({ status: 0, measured: true, coverageMeasured: true, examined: 0, count: 0, codes: {} });
    expect(['low', 'medium']).toContain(r.risk);
    expect(r.findings.length).toBeGreaterThan(0);
  });

  it('data.bin unreadable — still measured with every finding of the readable tree, exit 2', () => {
    const readable = jsonRuns.get('plain|readable')!;
    const locked = jsonRuns.get('plain|locked')!;
    expect(locked).toMatchObject({
      status: 2, measured: true, coverageMeasured: true, examined: 0, count: 1, codes: { EACCES: 1 },
    });
    expect(['low', 'medium']).toContain(locked.risk);
    expect(locked.reason).toBeUndefined();
    expect(locked.findings).toEqual([...readable.findings, UNREAD_FINDING].sort());
  });

  it('the text report keeps its findings block and names the unread file, exit 2', () => {
    const locked = textRuns.get('plain|locked')!;
    expect(locked.status).toBe(2);
    expect(locked.out).not.toContain('NOT MEASURED');
    expect(locked.out).toContain('── Findings');
    expect(locked.out).toMatch(/Not read\s+sub\/data\.bin\s+\(EACCES\)/);
    expect(locked.out).toContain('upper bound');
  });
});

describe('#588 check when the only input the run tried to read is unread', () => {
  it('is not measured, as before: exit 2 with the file counted', () => {
    expect(jsonRuns.get('tried|locked')).toMatchObject({
      status: 2, measured: false, risk: null, coverageMeasured: false, reason: 'target-unreadable',
      count: 1, codes: { EACCES: 1 },
    });
    const text = textRuns.get('tried|locked')!;
    expect(text.status).toBe(2);
    expect(text.out).toContain('NOT MEASURED');
  });
});

describe('#588 check when a check tried to read the unreadable file through a link to it', () => {
  it('is not measured, as before: exit 2 with the file counted once and named as the disk names it', () => {
    const r = jsonRuns.get('linked|locked')!;
    expect(r).toMatchObject({
      status: 2, measured: false, risk: null, coverageMeasured: false, reason: 'target-unreadable',
      examined: 0, count: 1, codes: { EACCES: 1 },
    });
    expect(r.findings).toContain(UNREAD_FINDING);
    const text = textRuns.get('linked|locked')!;
    expect(text.status).toBe(2);
    expect(text.out).toContain('NOT MEASURED');
  });
});
