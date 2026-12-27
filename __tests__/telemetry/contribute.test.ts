/**
 * Tests for community contribution module.
 *
 * Verifies:
 *   - Queue-based event storage (compatible with @opena2a/contribute format)
 *   - Scan event summary structure (no file paths, no name for a local tree)
 *   - Contributor token is stable across calls
 *   - Flush submits to correct endpoint
 *   - A shared scan is sent in the run that queued it, and a flush leaves
 *     events of other tools and for other registries in the queue
 *   - A share without the stored setting sends one batch and keeps nothing
 *   - Delayed consent tip after 3rd scan
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';

/**
 * Scratch HOME for `@opena2a/contribute`, set BEFORE that package loads.
 *
 * The package binds its queue path (dist/queue.js) and its contributor-salt
 * path (dist/contributor.js) from `homedir()` once, at module load, and never
 * consults OPENA2A_HOME. Without this, every queue and flush test below reads
 * and writes the developer's real ~/.opena2a/contribute-queue.json, a file any
 * other process on the machine may be writing at the same moment: a second
 * suite run in another checkout, or a real `hackmyagent secure --contribute`.
 * One such writer between `queueEvent` and `flushQueue` leaves the batch empty,
 * `flushQueue` returns early, and the stubbed `fetch` is never called.
 *
 * `vi.hoisted` runs ahead of the imports below, so the package's module-load
 * `homedir()` resolves here. `USERPROFILE` is what `homedir()` reads on Windows.
 *
 * Only the path is chosen here. This runs while vitest collects the file,
 * under `vitest list` too, where no hook would remove a directory, so the
 * `beforeAll` below creates it. The name is random and that `mkdirSync` is
 * exclusive, so the directory cannot be one another process made first.
 */
const scratch = await vi.hoisted(async () => {
  const { randomBytes } = await import('node:crypto');
  const { join } = await import('node:path');
  const { homedir, tmpdir } = await import('node:os');
  const realHome = homedir();
  const original = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE };
  const home = join(tmpdir(), `contribute-home-${randomBytes(8).toString('hex')}`);
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  return { home, realHome, original };
});

import {
  getContributorToken,
  generateContributorToken,
  buildScanEvent,
  buildLocalScanEvent,
  buildContributionPayloadFromDir,
  queueEvent,
  queueAndMaybeFlush,
  flushQueue,
  submitContribution,
  _setRegistryHealthProbe,
  _resetRegistryHealthProbe,
  type ContributionEvent,
} from '../../src/telemetry/contribute';
import {
  getQueuedEvents,
  clearQueue as sharedClearQueue,
} from '@opena2a/contribute';
import {
  recordScanAndMaybeShowTip,
  isContributeEnabled,
  shouldPromptContribute,
  incrementScanCount,
  saveContributeChoice,
  _resetBackend,
} from '../../src/telemetry/opt-in';
import type { SecurityFinding } from '../../src/hardening';
import { assertDistFreshIfPresent } from '../helpers/dist-freshness';
import { bodies, queuedEvents, runCli, startCaptureRegistry, type CaptureRegistry } from '../helpers/outbound-capture';
import { tempDir } from '../helpers/temp-dir';

function createTempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'contribute-test-'));
}

/**
 * The real `~/.opena2a` this run must not write into. Taken from the home
 * captured before the scratch HOME above replaced it.
 */
const REAL_OPENA2A_DIR = path.join(scratch.realHome, '.opena2a');

/**
 * Registry base URL for the flush tests. Loopback discard port: nothing is
 * listening and nothing routes off the machine, so a regression that puts a
 * real request back on this path fails loudly instead of passing against the
 * production registry. The health probe is stubbed as well -- this is the
 * belt to that brace.
 */
const UNROUTABLE_REGISTRY_URL = 'http://127.0.0.1:9';

/**
 * mtime of a file, or null when it does not exist. Either answer is a fine
 * baseline — the assertion is that it is the SAME answer afterwards.
 */
function mtimeOrNull(p: string): number | null {
  try {
    return fs.statSync(p).mtimeMs;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------
// Hermeticity: a per-run scratch OPENA2A_HOME for the whole file
// ---------------------------------------------------------------
//
// Recorded for HMA-20.AC3: the scratch home is set HERE, in this file, not in
// vitest.setup.ts. Both were allowed; this file is the smaller blast radius,
// because vitest.setup.ts is loaded by all 373 test files in the suite and two
// sibling branches are editing test files right now.
//
// src/telemetry/contribute.ts honours OPENA2A_HOME for both of the files
// it owns — contribute-health.json and contribute-retry.json — and reads the variable lazily inside each path helper, so setting it in a
// hook (rather than before the import) is enough.
//
// `@opena2a/contribute` does not honour OPENA2A_HOME: its queue and
// contributor-salt paths come from `homedir()` at module load. Those two files
// are isolated by the scratch HOME set in the `vi.hoisted` block at the top of
// this file, and the `queue isolation` describe below pins that.
//
// The nested describes that set their own OPENA2A_HOME still work: they capture
// the value on entry (which is this scratch dir) and restore it on exit.
let suiteHome: string;
let suiteHomeOriginalEnv: string | undefined;

beforeAll(() => {
  fs.mkdirSync(scratch.home, { mode: 0o700 });
  suiteHome = createTempDir();
  suiteHomeOriginalEnv = process.env.OPENA2A_HOME;
  process.env.OPENA2A_HOME = suiteHome;
});

afterAll(() => {
  if (suiteHomeOriginalEnv === undefined) {
    delete process.env.OPENA2A_HOME;
  } else {
    process.env.OPENA2A_HOME = suiteHomeOriginalEnv;
  }
  cleanupDir(suiteHome);
  for (const key of ['HOME', 'USERPROFILE'] as const) {
    const value = scratch.original[key];
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  cleanupDir(scratch.home);
});

function cleanupDir(dir: string): void {
  fs.rmSync(dir, { recursive: true, force: true });
}

/**
 * Sample findings with full detail (file paths, line numbers, descriptions, fix text).
 * The contribution module must strip all of this into summary stats only.
 */
function makeSampleFindings(): SecurityFinding[] {
  return [
    {
      checkId: 'CRED-001',
      name: 'Hardcoded API key',
      description: 'Found hardcoded API key in src/config.ts',
      category: 'credentials',
      severity: 'critical' as const,
      passed: false,
      message: 'API key sk-1234 found in source code',
      fixable: true,
      fixed: false,
      file: 'src/config.ts',
      line: 42,
      fix: 'Remove the key and use environment variables',
      details: { keyPattern: 'sk-*', context: 'const key = "sk-1234"' },
    },
    {
      checkId: 'MCP-003',
      name: 'MCP server config',
      description: 'MCP server config is world-readable',
      category: 'mcp',
      severity: 'high' as const,
      passed: false,
      message: 'File permissions are 0644',
      fixable: true,
      fixed: false,
      file: '.mcp/config.json',
      line: 1,
      fix: 'chmod 600 .mcp/config.json',
    },
    {
      checkId: 'GIT-001',
      name: 'Gitignore coverage',
      description: '.gitignore covers secrets',
      category: 'git',
      severity: 'low' as const,
      passed: true,
      message: 'OK',
      fixable: false,
    },
    {
      checkId: 'NET-002',
      name: 'TLS configuration',
      description: 'TLS is properly configured',
      category: 'network',
      severity: 'medium' as const,
      passed: true,
      message: 'TLS 1.3 enabled',
      fixable: false,
    },
  ] as SecurityFinding[];
}

// ---------------------------------------------------------------
// getContributorToken
// ---------------------------------------------------------------

describe('getContributorToken', () => {
  // The shared library (@opena2a/contribute) uses ~/.opena2a/ directly
  // (not OPENA2A_HOME); `os.homedir()` here is the scratch HOME set at the
  // top of this file, so the salt lands there and not in the real home.
  const opena2aDir = path.join(os.homedir(), '.opena2a');

  it('returns a 64-character hex string (SHA-256)', () => {
    const token = getContributorToken();
    expect(token).toMatch(/^[a-f0-9]{64}$/);
  });

  it('is stable across calls (same device, same salt)', () => {
    const token1 = getContributorToken();
    const token2 = getContributorToken();
    expect(token1).toBe(token2);
  });

  it('creates contributor-salt file in ~/.opena2a/', () => {
    getContributorToken();
    const saltPath = path.join(opena2aDir, 'contributor-salt');
    expect(fs.existsSync(saltPath)).toBe(true);
    const salt = fs.readFileSync(saltPath, 'utf-8').trim();
    expect(salt).toMatch(/^[a-f0-9]{64}$/);
  });

  it('is aliased as generateContributorToken', () => {
    expect(generateContributorToken).toBe(getContributorToken);
  });
});

// ---------------------------------------------------------------
// buildScanEvent
// ---------------------------------------------------------------

describe('buildScanEvent', () => {
  let tmpHome: string;
  let tmpDir: string;
  let originalEnv: string | undefined;

  beforeEach(() => {
    tmpHome = createTempDir();
    tmpDir = createTempDir();
    originalEnv = process.env.OPENA2A_HOME;
    process.env.OPENA2A_HOME = tmpHome;
  });

  afterEach(() => {
    if (originalEnv === undefined) {
      delete process.env.OPENA2A_HOME;
    } else {
      process.env.OPENA2A_HOME = originalEnv;
    }
    cleanupDir(tmpHome);
    cleanupDir(tmpDir);
  });

  it('produces a ContributionEvent with summary stats', () => {
    const findings = makeSampleFindings();
    const event = buildScanEvent('@test/my-agent', tmpDir, findings, 1200);

    expect(event.type).toBe('scan_result');
    expect(event.tool).toBe('hackmyagent');
    expect(event.toolVersion).toBeDefined();
    expect(event.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    expect(event.package?.name).toBe('@test/my-agent');
    expect(event.scanSummary).toBeDefined();
    expect(event.scanSummary!.totalChecks).toBe(4);
    expect(event.scanSummary!.passed).toBe(2);
    expect(event.scanSummary!.critical).toBe(1);
    expect(event.scanSummary!.high).toBe(1);
    expect(event.scanSummary!.medium).toBe(0);
    expect(event.scanSummary!.low).toBe(0);
    expect(event.scanSummary!.durationMs).toBe(1200);
    expect(event.scanSummary!.score).toBe(50);
    expect(event.scanSummary!.verdict).toBe('fail');
  });

  it('strips all PII -- no file paths, line numbers, descriptions', () => {
    const findings = makeSampleFindings();
    const event = buildScanEvent('test', tmpDir, findings, 500);
    const json = JSON.stringify(event);

    expect(json).not.toContain('src/config.ts');
    expect(json).not.toContain('.mcp/config.json');
    expect(json).not.toContain('Hardcoded API key');
    expect(json).not.toContain('world-readable');
    expect(json).not.toContain('sk-1234');
    expect(json).not.toContain('chmod');
    expect(json).not.toContain('keyPattern');
  });

  it('detects npm ecosystem from package.json', () => {
    fs.writeFileSync(
      path.join(tmpDir, 'package.json'),
      JSON.stringify({ name: 'test', version: '2.0.0' }),
    );

    const event = buildScanEvent('test', tmpDir, [], 100);
    expect(event.package?.ecosystem).toBe('npm');
    expect(event.package?.version).toBe('2.0.0');
  });

  it('detects pypi ecosystem from setup.py', () => {
    fs.writeFileSync(
      path.join(tmpDir, 'setup.py'),
      'setup(name="test", version="3.1.0")',
    );

    const event = buildScanEvent('test', tmpDir, [], 100);
    expect(event.package?.ecosystem).toBe('pypi');
    expect(event.package?.version).toBe('3.1.0');
  });

  it('falls back to github ecosystem', () => {
    const event = buildScanEvent('test', tmpDir, [], 100);
    expect(event.package?.ecosystem).toBe('github');
  });

  it('handles empty findings array', () => {
    const event = buildScanEvent('test', tmpDir, [], 100);
    expect(event.scanSummary!.totalChecks).toBe(0);
    expect(event.scanSummary!.passed).toBe(0);
    expect(event.scanSummary!.score).toBe(0);
  });

  it('computes verdict "pass" when no critical/high failures', () => {
    const findings: SecurityFinding[] = [
      {
        checkId: 'LOW-001', name: 'x', description: '', category: 'test',
        severity: 'low', passed: false, message: '', fixable: false,
      } as SecurityFinding,
    ];
    const event = buildScanEvent('test', tmpDir, findings, 100);
    expect(event.scanSummary!.verdict).toBe('pass');
  });

  it('computes verdict "warn" when high failures exist', () => {
    const findings: SecurityFinding[] = [
      {
        checkId: 'HIGH-001', name: 'x', description: '', category: 'test',
        severity: 'high', passed: false, message: '', fixable: false,
      } as SecurityFinding,
    ];
    const event = buildScanEvent('test', tmpDir, findings, 100);
    expect(event.scanSummary!.verdict).toBe('warn');
  });
});

describe('buildLocalScanEvent', () => {
  it('is the event buildScanEvent builds, without its package', () => {
    const at = '2026-01-02T03:04:05.000Z';
    const dir = tempDir('contribute-local-');
    const local = buildLocalScanEvent(makeSampleFindings(), 700, undefined, undefined, at);
    const { package: named, ...rest } = buildScanEvent('some-package', dir, makeSampleFindings(), 700, undefined, undefined, at);
    expect(named?.name).toBe('some-package');
    expect(local).not.toHaveProperty('package');
    expect(local).toEqual(rest);
  });
});

// ---------------------------------------------------------------
// buildContributionPayloadFromDir (legacy compat)
// ---------------------------------------------------------------

describe('buildContributionPayloadFromDir', () => {
  let tmpHome: string;
  let tmpDir: string;
  let originalEnv: string | undefined;

  beforeEach(() => {
    tmpHome = createTempDir();
    tmpDir = createTempDir();
    originalEnv = process.env.OPENA2A_HOME;
    process.env.OPENA2A_HOME = tmpHome;
  });

  afterEach(() => {
    if (originalEnv === undefined) {
      delete process.env.OPENA2A_HOME;
    } else {
      process.env.OPENA2A_HOME = originalEnv;
    }
    cleanupDir(tmpHome);
    cleanupDir(tmpDir);
  });

  it('returns a ContributionEvent (delegates to buildScanEvent)', () => {
    fs.writeFileSync(
      path.join(tmpDir, 'package.json'),
      JSON.stringify({ name: 'test', version: '2.0.0' }),
    );

    const payload = buildContributionPayloadFromDir('test', tmpDir, []);
    expect(payload.type).toBe('scan_result');
    expect(payload.tool).toBe('hackmyagent');
    expect(payload.package?.ecosystem).toBe('npm');
  });
});

// ---------------------------------------------------------------
// Queue operations
// ---------------------------------------------------------------

// The queue and flush tests below assert on the queue's exact contents, so
// they hold only if no other process can write that file. This pins that the
// file they use is the scratch one, by content rather than mtime: a real run
// elsewhere on the machine may legitimately touch the real file meanwhile.
describe('queue isolation', () => {
  afterEach(() => {
    sharedClearQueue();
  });

  it('keeps the shared queue and contributor salt under the scratch HOME, not the real one', () => {
    expect(os.homedir()).toBe(scratch.home);
    expect(scratch.home).not.toBe(scratch.realHome);

    const marker = `queue-isolation-${process.pid}-${Date.now()}`;
    queueEvent({
      type: 'scan_result',
      tool: 'hackmyagent',
      toolVersion: marker,
      timestamp: new Date().toISOString(),
    });
    getContributorToken();

    const scratchDir = path.join(scratch.home, '.opena2a');
    const scratchQueue = path.join(scratchDir, 'contribute-queue.json');
    expect(fs.existsSync(scratchQueue)).toBe(true);
    expect(fs.readFileSync(scratchQueue, 'utf-8')).toContain(marker);
    expect(fs.existsSync(path.join(scratchDir, 'contributor-salt'))).toBe(true);

    const realQueue = path.join(REAL_OPENA2A_DIR, 'contribute-queue.json');
    const realContents = fs.existsSync(realQueue) ? fs.readFileSync(realQueue, 'utf-8') : '';
    expect(realContents).not.toContain(marker);
  });
});

describe('queueEvent', () => {
  beforeEach(() => {
    sharedClearQueue();
  });

  afterEach(() => {
    sharedClearQueue();
  });

  it('queues events via shared library', () => {
    const event: ContributionEvent = {
      type: 'scan_result',
      tool: 'hackmyagent',
      toolVersion: '0.11.0',
      timestamp: new Date().toISOString(),
      package: { name: 'test' },
      scanSummary: {
        totalChecks: 10, passed: 8, critical: 0, high: 1,
        medium: 1, low: 0, score: 80, verdict: 'warn', durationMs: 500,
      },
    };

    queueEvent(event);

    const events = getQueuedEvents();
    expect(events.length).toBeGreaterThanOrEqual(1);
    const last = events[events.length - 1];
    expect(last.tool).toBe('hackmyagent');
  });

  it('appends multiple events', () => {
    const makeEvent = (name: string): ContributionEvent => ({
      type: 'scan_result',
      tool: 'hackmyagent',
      toolVersion: '0.11.0',
      timestamp: new Date().toISOString(),
      package: { name },
      scanSummary: {
        totalChecks: 5, passed: 5, critical: 0, high: 0,
        medium: 0, low: 0, score: 100, verdict: 'pass', durationMs: 200,
      },
    });

    queueEvent(makeEvent('pkg-a'));
    queueEvent(makeEvent('pkg-b'));

    const events = getQueuedEvents();
    expect(events.length).toBeGreaterThanOrEqual(2);
  });
});

// ---------------------------------------------------------------
// flushQueue (with mocked fetch AND a stubbed health probe)
// ---------------------------------------------------------------
//
// `flushQueue` will not call `submitBatch` until its pre-flight health probe
// says the registry is up, and that probe is a live node:https GET whose
// verdict is cached on disk for five minutes — the stubbed global `fetch` does
// not intercept it. Every test below therefore supplies its own verdict through
// `_setRegistryHealthProbe`. Nothing here reaches the network, and nothing here
// depends on what a previous run cached.

describe('flushQueue', () => {
  let healthProbe: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    sharedClearQueue();
    // Default verdict for this block: registry is up. Individual tests read
    // `healthProbe.mock.calls` to assert whether the probe was consulted.
    healthProbe = vi.fn(async () => true);
    _setRegistryHealthProbe(healthProbe as never);
  });

  afterEach(() => {
    _resetRegistryHealthProbe();
    vi.unstubAllGlobals();
    sharedClearQueue();
  });

  it('HMA-20.AC1 submits batch to /api/v1/contribute endpoint', async () => {
    const response = { ok: true, json: async () => ({}) };
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(response));

    // Queue an event first
    queueEvent({
      type: 'scan_result',
      tool: 'hackmyagent',
      toolVersion: '0.11.0',
      timestamp: new Date().toISOString(),
      scanSummary: {
        totalChecks: 5, passed: 5, critical: 0, high: 0,
        medium: 0, low: 0, score: 100, verdict: 'pass', durationMs: 100,
      },
    });

    const ok = await flushQueue();

    expect(ok).toBe(true);
    // The probe was consulted for the default registry, and answered from the
    // stub above rather than from api.oa2a.org.
    expect(healthProbe).toHaveBeenCalledWith('https://api.oa2a.org');
    // A string comparison against a recorded mock call -- the stubbed `fetch`
    // never opened a connection to this URL.
    const fetchCall = (fetch as any).mock.calls[0];
    expect(fetchCall[0]).toBe('https://api.oa2a.org/api/v1/contribute');
    expect(fetchCall[1].method).toBe('POST');

    // Queue should be empty after successful flush
    const events = getQueuedEvents();
    expect(events).toHaveLength(0);
  });

  it('HMA-20.AC1 uses custom registry URL when provided', async () => {
    const response = { ok: true, json: async () => ({}) };
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(response));

    queueEvent({
      type: 'scan_result',
      tool: 'hackmyagent',
      toolVersion: '0.11.0',
      timestamp: new Date().toISOString(),
    }, UNROUTABLE_REGISTRY_URL);

    // Deliberately unroutable: port 9 (discard) on loopback. If the seam ever
    // regresses and something here does open a socket, this test hangs or
    // refuses instead of quietly succeeding against a real host.
    await flushQueue(UNROUTABLE_REGISTRY_URL);

    expect(healthProbe).toHaveBeenCalledWith(UNROUTABLE_REGISTRY_URL);
    const fetchCall = (fetch as any).mock.calls[0];
    expect(fetchCall[0]).toBe(`${UNROUTABLE_REGISTRY_URL}/api/v1/contribute`);
  });

  it('HMA-20.AC2 keeps events in queue on network failure', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValueOnce(new Error('ECONNREFUSED')));

    queueEvent({
      type: 'scan_result',
      tool: 'hackmyagent',
      toolVersion: '0.11.0',
      timestamp: new Date().toISOString(),
    }, UNROUTABLE_REGISTRY_URL);

    const ok = await flushQueue(UNROUTABLE_REGISTRY_URL);
    expect(ok).toBe(false);

    // The failure came from the POST, not from the pre-flight probe: the probe
    // ran and said "healthy", so this is the submit path being exercised.
    expect(healthProbe).toHaveBeenCalledTimes(1);
    expect((fetch as any).mock.calls).toHaveLength(1);

    // Events should still be in queue
    const events = getQueuedEvents();
    expect(events.length).toBeGreaterThanOrEqual(1);
  });

  it('HMA-20.AC3 returns true for empty queue without touching the real home', async () => {
    // The scratch home from the file-level beforeAll is in force, and it is not
    // the developer's ~/.opena2a.
    expect(process.env.OPENA2A_HOME).toBe(suiteHome);
    expect(process.env.OPENA2A_HOME).not.toBe(REAL_OPENA2A_DIR);

    const before = ['contribute-health.json', 'contribute-retry.json'].map(f =>
      mtimeOrNull(path.join(REAL_OPENA2A_DIR, f)),
    );

    const ok = await flushQueue();
    expect(ok).toBe(true);

    // Empty queue short-circuits ahead of the probe -- no verdict is needed,
    // so no health cache is consulted or written anywhere.
    expect(healthProbe).not.toHaveBeenCalled();

    const after = ['contribute-health.json', 'contribute-retry.json'].map(f =>
      mtimeOrNull(path.join(REAL_OPENA2A_DIR, f)),
    );
    expect(after).toEqual(before);
  });
});

// ---------------------------------------------------------------
// queueAndMaybeFlush: the run that queues an event sends it
// ---------------------------------------------------------------

describe('queueAndMaybeFlush', () => {
  const OTHER_REGISTRY_URL = 'http://127.0.0.1:10';
  const queuePath = path.join(scratch.home, '.opena2a', 'contribute-queue.json');
  let home: string;
  let healthy: boolean;
  let healthProbe: ReturnType<typeof vi.fn>;
  let post: ReturnType<typeof vi.fn>;

  const scan = (name: string, tool = 'hackmyagent'): ContributionEvent => ({
    type: 'scan_result', tool, toolVersion: '1.0.0', timestamp: '2026-01-02T03:04:05.000Z', package: { name },
  });
  const sentNames = (): string[][] =>
    post.mock.calls.map(([, init]) => JSON.parse(init.body).events.map((e: ContributionEvent) => e.package?.name));
  const queuedNames = (): Array<string | undefined> => getQueuedEvents().map(e => e.package?.name);
  const retryPath = (): string => path.join(home, 'contribute-retry.json');
  const writeRetry = (lastAttemptAgoMs: number, nextRetryInMs: number): void => {
    fs.writeFileSync(retryPath(), JSON.stringify({
      lastAttemptAt: new Date(Date.now() - lastAttemptAgoMs).toISOString(),
      nextRetryAt: new Date(Date.now() + nextRetryInMs).toISOString(),
      retryCount: 1,
    }));
  };

  beforeEach(() => {
    sharedClearQueue();
    home = tempDir('contribute-flush-');
    vi.stubEnv('OPENA2A_HOME', home);
    // The stored setting is on: without it a run sends its one event and queues nothing.
    _resetBackend();
    saveContributeChoice(true);
    healthy = true;
    healthProbe = vi.fn(async () => healthy);
    _setRegistryHealthProbe(healthProbe as never);
    post = vi.fn(async () => ({ ok: true, json: async () => ({}) }));
    vi.stubGlobal('fetch', post);
  });

  afterEach(() => {
    _resetRegistryHealthProbe();
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
    _resetBackend();
    sharedClearQueue();
  });

  it('sends the one event it queued, to the registry of the run, and nothing else', async () => {
    await queueAndMaybeFlush(scan('own'), `${UNROUTABLE_REGISTRY_URL}/`);

    expect(post).toHaveBeenCalledTimes(1);
    const [url, init] = post.mock.calls[0];
    expect(url).toBe(`${UNROUTABLE_REGISTRY_URL}/api/v1/contribute`);
    // Exactly the event: the registry recorded in the queue is not sent.
    expect(JSON.parse(init.body).events).toEqual([scan('own')]);
    expect(getQueuedEvents()).toEqual([]);
    expect(fs.readdirSync(home)).toEqual(['config.json']);
  });

  it('leaves an event queued for another registry in the queue, and sends it to its own registry later', async () => {
    queueEvent(scan('elsewhere'), OTHER_REGISTRY_URL);
    await queueAndMaybeFlush(scan('own'), UNROUTABLE_REGISTRY_URL);
    expect(sentNames()).toEqual([['own']]);
    expect(queuedNames()).toEqual(['elsewhere']);

    await flushQueue(OTHER_REGISTRY_URL);
    expect(post.mock.calls[1][0]).toBe(`${OTHER_REGISTRY_URL}/api/v1/contribute`);
    expect(sentNames()[1]).toEqual(['elsewhere']);
    expect(queuedNames()).toEqual([]);
  });

  it("leaves other tools' events in the queue as they were, with or without a recorded registry", async () => {
    const others = [scan('no-registry', 'other-tool'), { ...scan('same-registry', 'other-tool'), registry: UNROUTABLE_REGISTRY_URL }];
    fs.writeFileSync(queuePath, JSON.stringify({ events: others }));

    await queueAndMaybeFlush(scan('own'), UNROUTABLE_REGISTRY_URL);
    expect(sentNames()).toEqual([['own']]);
    expect(getQueuedEvents()).toEqual(others);
  });

  it('keeps an event queued while the batch was being sent', async () => {
    post.mockImplementationOnce(async () => {
      queueEvent(scan('own'), UNROUTABLE_REGISTRY_URL);
      queueEvent(scan('later'), UNROUTABLE_REGISTRY_URL);
      return { ok: true, json: async () => ({}) };
    });
    await queueAndMaybeFlush(scan('own'), UNROUTABLE_REGISTRY_URL);
    expect(sentNames()).toEqual([['own']]);
    expect(queuedNames()).toEqual(['own', 'later']);
  });

  it('after a failure, queues without a request until the retry is due, then sends what is queued', async () => {
    healthy = false;
    await queueAndMaybeFlush(scan('first'), UNROUTABLE_REGISTRY_URL);
    expect(healthProbe).toHaveBeenCalledTimes(1);
    expect(fs.existsSync(retryPath())).toBe(true);

    healthy = true;
    // More than ten events: the number queued does not end the backoff.
    for (let i = 0; i < 11; i++) await queueAndMaybeFlush(scan(`waiting-${i}`), UNROUTABLE_REGISTRY_URL);
    expect(healthProbe).toHaveBeenCalledTimes(1);
    expect(post).not.toHaveBeenCalled();

    writeRetry(6 * 60_000, -60_000);
    await queueAndMaybeFlush(scan('due'), UNROUTABLE_REGISTRY_URL);
    expect(sentNames()).toEqual([['first', ...Array.from({ length: 11 }, (_, i) => `waiting-${i}`), 'due']]);
    expect(queuedNames()).toEqual([]);
    expect(fs.existsSync(retryPath())).toBe(false);
  });

  it('after seven days without an attempt, drops its own old events for that registry only, and sends the new one', async () => {
    queueEvent(scan('stale'), UNROUTABLE_REGISTRY_URL);
    queueEvent(scan('elsewhere'), OTHER_REGISTRY_URL);
    queueEvent(scan('other', 'other-tool'), UNROUTABLE_REGISTRY_URL);
    writeRetry(8 * 24 * 60 * 60_000, -7 * 24 * 60 * 60_000);

    await queueAndMaybeFlush(scan('own'), UNROUTABLE_REGISTRY_URL);
    expect(sentNames()).toEqual([['own']]);
    expect(queuedNames()).toEqual(['elsewhere', 'other']);
  });
});

// ---------------------------------------------------------------
// queueAndMaybeFlush: the stored setting decides between queue and one-off
// ---------------------------------------------------------------

describe('queueAndMaybeFlush, by the stored setting', () => {
  const salt = path.join(scratch.home, '.opena2a', 'contributor-salt');
  const earlier: ContributionEvent = {
    type: 'scan_result', tool: 'other-tool', toolVersion: '1.0.0', timestamp: '2026-01-02T03:04:05.000Z',
  };
  let home: string;
  let previousHome: string | undefined;

  beforeEach(() => {
    home = tempDir('contribute-one-off-');
    previousHome = process.env.OPENA2A_HOME;
    process.env.OPENA2A_HOME = home;
    _resetBackend();
    sharedClearQueue();
    fs.rmSync(salt, { force: true });
  });

  afterEach(() => {
    process.env.OPENA2A_HOME = previousHome;
    _resetBackend();
    _resetRegistryHealthProbe();
    vi.unstubAllGlobals();
    sharedClearQueue();
  });

  it.each([
    ['no stored choice', undefined, true],
    ['a stored no', false, true],
    ['a registry that refuses the batch', undefined, false],
  ])('with %s, sends one batch of this event alone and keeps nothing', async (_label, choice, accepted) => {
    if (choice !== undefined) saveContributeChoice(choice);
    const send = vi.fn(async () => ({ ok: accepted, status: accepted ? 200 : 503 }));
    vi.stubGlobal('fetch', send);
    queueEvent(earlier);
    const queuedBefore = getQueuedEvents();
    expect(queuedBefore).toMatchObject([earlier]);
    const event = buildLocalScanEvent([], 5);

    await queueAndMaybeFlush(event, UNROUTABLE_REGISTRY_URL);

    expect(send).toHaveBeenCalledTimes(1);
    const [url, init] = send.mock.calls[0] as unknown as [string, { body: string }];
    expect(url).toBe(`${UNROUTABLE_REGISTRY_URL}/api/v1/contribute`);
    const body = JSON.parse(init.body);
    expect(body.contributorToken).toBe('anonymous');
    expect(body.events).toEqual([event]);
    expect(fs.existsSync(salt)).toBe(false);
    // What was queued before is neither sent nor dropped, and no retry is due.
    expect(getQueuedEvents()).toEqual(queuedBefore);
    expect(fs.existsSync(path.join(home, 'contribute-retry.json'))).toBe(false);
  });

  it('with the stored setting on, queues the event and sends it with the device token', async () => {
    saveContributeChoice(true);
    _setRegistryHealthProbe(async () => true);
    const send = vi.fn(async () => {
      // The event is in the queue while the request is made.
      expect(getQueuedEvents()).toMatchObject([event]);
      return { ok: true, json: async () => ({}) };
    });
    vi.stubGlobal('fetch', send);
    const event = buildLocalScanEvent([], 5);

    await queueAndMaybeFlush(event, UNROUTABLE_REGISTRY_URL);

    expect(send).toHaveBeenCalledTimes(1);
    const [, init] = send.mock.calls[0] as unknown as [string, { body: string }];
    const body = JSON.parse(init.body);
    expect(body.contributorToken).toMatch(/^[0-9a-f]{64}$/);
    expect(body.contributorToken).toBe(getContributorToken());
    expect(body.events).toEqual([event]);
    expect(fs.existsSync(salt)).toBe(true);
    expect(getQueuedEvents()).toEqual([]);
  });
});

// ---------------------------------------------------------------
// One `secure` run against a stub registry
// ---------------------------------------------------------------

describe('a sharing `secure` run', () => {
  let dir: string;
  let target: string;
  let registry: CaptureRegistry;

  // The health probe speaks https, which the stub registry does not, so the
  // run starts with a verdict from a moment ago.
  const healthyRegistry = ({ opena2aHome }: { opena2aHome: string }): void => {
    fs.writeFileSync(path.join(opena2aHome, 'contribute-health.json'), JSON.stringify({ checkedAt: new Date().toISOString(), healthy: true }));
  };
  // The stored setting is on, so the run queues its event before it sends it.
  const storedChoice = (dirs: { opena2aHome: string }): void => {
    healthyRegistry(dirs);
    fs.writeFileSync(path.join(dirs.opena2aHome, 'config.json'), JSON.stringify({ contribute: { enabled: true } }) + '\n');
  };

  beforeAll(async () => {
    assertDistFreshIfPresent();
    dir = tempDir('contribute-secure-');
    target = path.join(dir, 'target');
    fs.mkdirSync(target);
    fs.writeFileSync(path.join(target, 'package.json'), '{"name":"shared-scan","version":"1.2.3"}\n');
    fs.writeFileSync(path.join(target, 'index.js'), 'console.log("hello");\n');
    registry = await startCaptureRegistry(dir);
  }, 30_000);

  afterAll(() => registry?.stop());

  it('makes exactly one POST to /api/v1/contribute, with one scan_result event and no scan_ping', () => {
    const run = runCli(['secure', target, '--contribute'], { runDir: path.join(dir, 'shared'), registry, before: storedChoice });
    const sent = bodies(run, 'POST /api/v1/contribute');
    expect(sent, run.stderr).toHaveLength(1);
    expect(sent[0].events.map((e: ContributionEvent) => e.type)).toEqual(['scan_result']);
    // The target is a local tree, so the event does not hold the name in its package.json.
    expect(sent[0].events[0]).not.toHaveProperty('package');
    expect(JSON.stringify(sent[0])).not.toContain('shared-scan');
    expect(queuedEvents(run)).toEqual([]);
    expect(fs.existsSync(path.join(run.opena2aHome, 'contribute-ping.json'))).toBe(false);
  }, 240_000);

  it('makes none without --contribute or a stored choice', () => {
    const run = runCli(['secure', target], { runDir: path.join(dir, 'not-shared'), registry, before: healthyRegistry });
    expect(run.stdout).toContain('shared-scan');
    expect(bodies(run, 'POST /api/v1/contribute')).toEqual([]);
    expect(fs.existsSync(path.join(run.home, '.opena2a', 'contribute-queue.json'))).toBe(false);
  }, 240_000);
});

// ---------------------------------------------------------------
// submitContribution (legacy compat)
// ---------------------------------------------------------------

// `submitContribution` is a thin wrapper over `flushQueue`, so it inherits the
// same pre-flight health probe and needs the same stub.
describe('submitContribution', () => {
  let healthProbe: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    sharedClearQueue();
    healthProbe = vi.fn(async () => true);
    _setRegistryHealthProbe(healthProbe as never);
  });

  afterEach(() => {
    _resetRegistryHealthProbe();
    vi.unstubAllGlobals();
    sharedClearQueue();
  });

  it('HMA-20.AC1 queues event and flushes (legacy compat)', async () => {
    const response = { ok: true, json: async () => ({}) };
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(response));

    const event: ContributionEvent = {
      type: 'scan_result',
      tool: 'hackmyagent',
      toolVersion: '0.11.0',
      timestamp: new Date().toISOString(),
    };

    const result = await submitContribution(event, UNROUTABLE_REGISTRY_URL);
    expect(result.success).toBe(true);
    expect(healthProbe).toHaveBeenCalledWith(UNROUTABLE_REGISTRY_URL);
  });

  it('HMA-20.AC3 handles network errors gracefully, recording retry state under the scratch home', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValueOnce(new Error('ECONNREFUSED')));

    const realRetry = path.join(REAL_OPENA2A_DIR, 'contribute-retry.json');
    const realRetryBefore = mtimeOrNull(realRetry);

    const event: ContributionEvent = {
      type: 'scan_result',
      tool: 'hackmyagent',
      toolVersion: '0.11.0',
      timestamp: new Date().toISOString(),
    };

    const result = await submitContribution(event, UNROUTABLE_REGISTRY_URL);
    expect(result.success).toBe(false);

    // The failed flush recorded backoff state. It landed in the scratch
    // OPENA2A_HOME, and the developer's copy was left alone.
    expect(fs.existsSync(path.join(suiteHome, 'contribute-retry.json'))).toBe(true);
    expect(mtimeOrNull(realRetry)).toBe(realRetryBefore);
  });
});

// ---------------------------------------------------------------
// recordScanAndMaybeShowTip (delayed consent)
// ---------------------------------------------------------------

describe('recordScanAndMaybeShowTip', () => {
  let tmpHome: string;
  let originalEnv: string | undefined;

  beforeEach(() => {
    tmpHome = createTempDir();
    originalEnv = process.env.OPENA2A_HOME;
    process.env.OPENA2A_HOME = tmpHome;
    _resetBackend(); // Force local backend using OPENA2A_HOME
  });

  afterEach(() => {
    if (originalEnv === undefined) {
      delete process.env.OPENA2A_HOME;
    } else {
      process.env.OPENA2A_HOME = originalEnv;
    }
    _resetBackend();
    cleanupDir(tmpHome);
  });

  it('returns null for first two scans', () => {
    expect(recordScanAndMaybeShowTip()).toBeNull();
    expect(recordScanAndMaybeShowTip()).toBeNull();
  });

  it('returns tip string on 3rd scan', () => {
    recordScanAndMaybeShowTip(); // scan 1
    recordScanAndMaybeShowTip(); // scan 2
    const tip = recordScanAndMaybeShowTip(); // scan 3
    expect(tip).not.toBeNull();
    expect(tip).toContain('community trust data');
    expect(tip).toContain('--contribute');
  });

  it('does not show tip if already opted in', () => {
    saveContributeChoice(true);
    recordScanAndMaybeShowTip(); // scan 1
    recordScanAndMaybeShowTip(); // scan 2
    const tip = recordScanAndMaybeShowTip(); // scan 3
    expect(tip).toBeNull();
  });

  it('does not show tip again after dismissal (30-day cooldown)', () => {
    recordScanAndMaybeShowTip(); // scan 1
    recordScanAndMaybeShowTip(); // scan 2
    const tip = recordScanAndMaybeShowTip(); // scan 3 -- shows tip, marks dismissed
    expect(tip).not.toBeNull();

    // 4th scan -- should not show again
    const tip2 = recordScanAndMaybeShowTip();
    expect(tip2).toBeNull();
  });

  // #1111 — a run that cannot print the tip (pipe, --json) used to start the
  // 30-day cooldown anyway, so the user never saw it.
  it('counts a run that will not print the tip, without starting the cooldown', () => {
    expect(recordScanAndMaybeShowTip({ willPrint: false })).toBeNull(); // scan 1
    expect(recordScanAndMaybeShowTip({ willPrint: false })).toBeNull(); // scan 2
    expect(recordScanAndMaybeShowTip({ willPrint: false })).toBeNull(); // scan 3

    const config = JSON.parse(fs.readFileSync(path.join(tmpHome, 'config.json'), 'utf-8'));
    expect(config.telemetry.scanCount).toBe(3);
    expect(config.telemetry.contributePromptDismissedAt).toBeUndefined();

    // The next run that prints the tip still gets it.
    const tip = recordScanAndMaybeShowTip({ willPrint: true });
    expect(tip).toContain('community trust data');
  });
});
