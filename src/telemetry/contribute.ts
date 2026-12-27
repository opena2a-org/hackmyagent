/**
 * Community Contribution Module
 *
 * Builds scan events from SecurityFinding arrays (ecosystem detection,
 * finding-to-summary conversion), queues them, and sends them in the run
 * that queued them. The queue file, the contributor token and the request
 * come from @opena2a/contribute.
 *
 * Queue file: ~/.opena2a/contribute-queue.json, shared by every tool on the
 *             machine. A send takes, and removes, only the events of the tool
 *             that sends, recorded for the registry it sends to.
 * Endpoint:   POST <registry>/api/v1/contribute (default api.oa2a.org)
 *
 * What a scan event holds: the tool and its version, the time of the scan,
 * and a summary (how many checks ran and passed, the failed count per
 * severity, score, verdict, exit code, duration, and for each check that was
 * suppressed or out of scope its id, name, category, severity, count and what
 * set it aside). It holds no file path, source code or finding description.
 * An event of a local tree names no package: not the folder, not the project
 * in its package.json (`buildLocalScanEvent`). An event of a package the tool
 * downloaded or found installed holds the package's name, version and
 * ecosystem (`buildScanEvent`).
 *
 * A batch adds the time it was submitted and a contributor token. With the
 * stored setting on, the token is a hash made from a salt file kept on this
 * device, the same on every run. Without it, the token is the fixed word in
 * `ONE_OFF_TOKEN` and no salt is made.
 */

import {
  getContributorToken as sharedGetContributorToken,
  queueEvent as sharedQueueEvent,
  getQueuedEvents as sharedGetQueuedEvents,
  submitBatch,
} from '@opena2a/contribute';
import type {
  ContributionEvent,
  ContributionBatch,
} from '@opena2a/contribute';
import type { SettledOutcome } from '../hardening/settled-outcome';
import { existsSync, readFileSync, writeFileSync } from 'fs';
import { homedir } from 'os';
import { join } from 'path';
import { VERSION } from '../index';
import { isContributeEnabled } from './opt-in';
import type { SecurityFinding } from '../hardening';

// ---------------------------------------------------------------------------
// Re-export types from @opena2a/contribute
// ---------------------------------------------------------------------------

export type { ContributionEvent, ContributionBatch };

// ---------------------------------------------------------------------------
// Contributor token (delegated to @opena2a/contribute)
// ---------------------------------------------------------------------------

export const getContributorToken = sharedGetContributorToken;

// ---------------------------------------------------------------------------
// Queue operations
// ---------------------------------------------------------------------------
//
// Every tool on the machine queues into one file, and tools can point at
// different registries, so each event is stored with the registry it is meant
// for, in the `registry` field newer versions of @opena2a/contribute use. The
// field is removed before an event is sent. An event stored without one has no
// known destination: it is neither sent nor removed here.

const TOOL = 'hackmyagent';
const DEFAULT_REGISTRY_URL = 'https://api.oa2a.org';

/** The file @opena2a/contribute keeps the queue in. It is bound to the home directory, not to OPENA2A_HOME. */
const QUEUE_PATH = join(homedir(), '.opena2a', 'contribute-queue.json');

interface QueuedEvent extends ContributionEvent {
  registry?: string;
}

/** The form a registry URL is stored and compared in. */
function normalizeRegistryUrl(registryUrl?: string): string {
  return (registryUrl || DEFAULT_REGISTRY_URL).replace(/\/+$/, '');
}

/** Queue an event for `registryUrl` (the default registry when omitted). */
export function queueEvent(event: ContributionEvent, registryUrl?: string): void {
  const queued: QueuedEvent = { ...event, registry: normalizeRegistryUrl(registryUrl) };
  sharedQueueEvent(queued);
}

/** The stored events of `tool` recorded for `registry`. */
function queuedFor(registry: string, tool: string): QueuedEvent[] {
  const events: QueuedEvent[] = sharedGetQueuedEvents();
  return events.filter(e => e?.registry === registry && e.tool === tool);
}

/** The batch that sends `queued`, each event without its `registry` field. */
function buildBatch(queued: QueuedEvent[]): ContributionBatch {
  return {
    contributorToken: getContributorToken(),
    events: queued.map(({ registry: _registry, ...event }) => event),
    submittedAt: new Date().toISOString(),
  };
}

/**
 * Remove `entries` from the queue file. The file is read again first, so an
 * event queued since `entries` was read stays, as does every event not listed.
 */
function removeFromQueue(entries: QueuedEvent[]): void {
  if (entries.length === 0) return;
  const pending = new Map<string, number>();
  for (const entry of entries) {
    const key = JSON.stringify(entry);
    pending.set(key, (pending.get(key) ?? 0) + 1);
  }
  const events = sharedGetQueuedEvents().filter(entry => {
    const key = JSON.stringify(entry);
    const left = pending.get(key) ?? 0;
    if (left === 0) return true;
    pending.set(key, left - 1);
    return false;
  });
  writeFileSync(QUEUE_PATH, JSON.stringify({ events }), { mode: 0o600 });
}

// ---------------------------------------------------------------------------
// Ecosystem and version detection (HMA-specific)
// ---------------------------------------------------------------------------

function detectEcosystem(directory: string): string {
  if (existsSync(join(directory, 'package.json'))) return 'npm';
  if (
    existsSync(join(directory, 'setup.py')) ||
    existsSync(join(directory, 'pyproject.toml'))
  ) {
    return 'pypi';
  }
  return 'github';
}

function detectPackageVersion(directory: string, ecosystem: string): string {
  try {
    if (ecosystem === 'npm') {
      const pkg = JSON.parse(readFileSync(join(directory, 'package.json'), 'utf-8'));
      return pkg.version || '';
    }
    if (ecosystem === 'pypi') {
      const setupPath = join(directory, 'setup.py');
      if (existsSync(setupPath)) {
        const content = readFileSync(setupPath, 'utf-8');
        const match = content.match(/version\s*=\s*['"]([^'"]+)['"]/);
        if (match) return match[1];
      }
    }
  } catch {
    // Non-fatal: version detection is best-effort
  }
  return '';
}

// ---------------------------------------------------------------------------
// Build contribution event from scan findings (HMA-specific adapter)
// ---------------------------------------------------------------------------

/**
 * Severity ladder for callers with NO settled `secure` record behind them
 * (scan-soul's converted controls, detect). A `secure` run never reaches
 * this: its sites pass the settled record, and the event reads that (#519 —
 * this ladder was the third spelling of one run's verdict across the wires).
 */
function computeVerdict(findings: SecurityFinding[]): string {
  const critical = findings.filter(f => !f.passed && f.severity === 'critical').length;
  const high = findings.filter(f => !f.passed && f.severity === 'high').length;
  if (critical > 0) return 'fail';
  if (high > 0) return 'warn';
  return 'pass';
}

/** The package an event names: its name, and the ecosystem and version read from `directory`. */
function eventPackage(packageName: string, directory: string): { name: string; version?: string; ecosystem: string } {
  const ecosystem = detectEcosystem(directory);
  const version = detectPackageVersion(directory, ecosystem);
  return {
    name: packageName,
    version: version || undefined,
    ecosystem,
  };
}

/**
 * Build the ContributionEvent of a scan of a local tree. It has no `package`:
 * the name of a folder or of an unpublished project is the user's own, and
 * names nothing the registry can look up.
 *
 * Reduces the finding list to a summary: the number of checks and of passed
 * checks, the failed count per severity, the score, the verdict and the scan's
 * duration. With a settled record it adds the exit code, the score before the
 * clamp and whether the clamp applied, and for each suppressed or out-of-scope
 * check its id, name, category, severity, count and what suppressed it. No
 * file path or description is copied from the finding list.
 *
 * #464/#519 — with a settled record, every figure is READ from it: `score`
 * is the displayed 0-100 (never a passed/total ratio — that ratio reported
 * 0 for any tree with one failure), `verdict` is the settled band, the
 * severity counts are the record's, and `totalChecks` is the count of
 * completed check executions from the run's own coverage record, or OMITTED
 * when the run kept none — a derived stand-in number is worse than no
 * number.
 */
export function buildLocalScanEvent(
  findings: SecurityFinding[],
  durationMs: number,
  settled?: SettledOutcome,
  completedChecks?: number,
  // The time of the scan. Absent, the event is stamped when it is built.
  timestamp: string = new Date().toISOString(),
): ContributionEvent {
  const base = {
    type: 'scan_result' as const,
    tool: TOOL,
    toolVersion: VERSION,
    timestamp,
  };

  if (settled) {
    if (settled.verdict === null) {
      // Fail closed: `outboundAllowed` withholds exit-2 runs before this is
      // ever built; a null verdict here is a caller bug, not an event.
      throw new Error('a run at EXIT_UNMEASURED never contributes (#464)');
    }
    return {
      ...base,
      scanSummary: {
        ...(completedChecks !== undefined ? { totalChecks: completedChecks } : {}),
        passed: findings.filter(f => f.passed).length,
        critical: settled.counts.critical,
        high: settled.counts.high,
        medium: settled.counts.medium,
        low: settled.counts.low,
        score: settled.score,
        verdict: settled.verdict,
        durationMs,
        // Settled-outcome extras (@opena2a/contribute 0.3.0): the exit code,
        // the pre-clamp score, and the identity-only suppression rows.
        exitCode: settled.exitCode,
        ...(settled.rawScore !== undefined ? { rawScore: settled.rawScore } : {}),
        ...(settled.scoreClamped !== undefined ? { scoreClamped: settled.scoreClamped } : {}),
        ...(settled.suppressed ? { suppressed: settled.suppressed } : {}),
        ...(settled.outOfScope ? { outOfScope: settled.outOfScope } : {}),
      },
    };
  }

  const total = findings.length;
  const passed = findings.filter(f => f.passed).length;
  const failed = findings.filter(f => !f.passed);

  return {
    ...base,
    scanSummary: {
      totalChecks: total,
      passed,
      critical: failed.filter(f => f.severity === 'critical').length,
      high: failed.filter(f => f.severity === 'high').length,
      medium: failed.filter(f => f.severity === 'medium').length,
      low: failed.filter(f => f.severity === 'low').length,
      score: total > 0 ? Math.round((passed / total) * 100) : 0,
      verdict: computeVerdict(findings),
      durationMs,
    },
  };
}

/**
 * Build the ContributionEvent of a scan of a package the tool downloaded or
 * found installed: the event `buildLocalScanEvent` builds, with the package's
 * name, and its ecosystem and version read from `directory`.
 */
export function buildScanEvent(
  packageName: string,
  directory: string,
  ...scan: Parameters<typeof buildLocalScanEvent>
): ContributionEvent {
  return { ...buildLocalScanEvent(...scan), package: eventPackage(packageName, directory) };
}

// ---------------------------------------------------------------------------
// Registry health cache
// ---------------------------------------------------------------------------
//
// Pre-flight health check: GET /health (3s timeout) before any flush attempt.
// Cached for HEALTH_CACHE_TTL_MS to avoid hitting /health on every scan.
// Result stored in ~/.opena2a/contribute-health.json.

const HEALTH_CACHE_TTL_MS = 5 * 60 * 1000;   // 5 minutes

interface HealthCache {
  checkedAt: string;
  healthy: boolean;
  status?: string;
}

function getHealthCachePath(): string {
  const os = require('os');
  const path = require('path');
  const home = process.env.OPENA2A_HOME || path.join(os.homedir(), '.opena2a');
  return path.join(home, 'contribute-health.json');
}

function readHealthCache(): HealthCache | null {
  try {
    const { readFileSync, existsSync } = require('fs');
    const p = getHealthCachePath();
    if (!existsSync(p)) return null;
    const cache: HealthCache = JSON.parse(readFileSync(p, 'utf-8'));
    if (Date.now() - new Date(cache.checkedAt).getTime() > HEALTH_CACHE_TTL_MS) return null;
    return cache;
  } catch {
    return null;
  }
}

function writeHealthCache(healthy: boolean, status?: string): void {
  try {
    const { writeFileSync, mkdirSync } = require('fs');
    const path = require('path');
    const p = getHealthCachePath();
    mkdirSync(path.dirname(p), { recursive: true });
    const cache: HealthCache = { checkedAt: new Date().toISOString(), healthy, status };
    writeFileSync(p, JSON.stringify(cache, null, 2) + '\n', { mode: 0o600 });
  } catch { /* Non-fatal */ }
}

/**
 * Check registry health. Returns true if healthy.
 * Uses a 3-second timeout and caches the result for 5 minutes.
 * Completely silent — never throws, never surfaces to user.
 */
async function checkRegistryHealth(baseUrl: string): Promise<boolean> {
  const cached = readHealthCache();
  if (cached !== null) return cached.healthy;

  try {
    const { request } = await import('node:https');
    const { URL } = await import('node:url');
    const url = new URL('/health', baseUrl);
    const healthy = await new Promise<boolean>((resolve) => {
      const req = request(
        { hostname: url.hostname, port: url.port || 443, path: url.pathname, method: 'GET', timeout: 3000 },
        (res) => {
          let body = '';
          res.on('data', (d: Buffer) => { body += d.toString(); });
          res.on('end', () => {
            try {
              const parsed = JSON.parse(body);
              const ok = res.statusCode === 200 && parsed.status === 'healthy';
              writeHealthCache(ok, parsed.status);
              resolve(ok);
            } catch {
              writeHealthCache(false);
              resolve(false);
            }
          });
        },
      );
      req.on('timeout', () => { req.destroy(); writeHealthCache(false, 'timeout'); resolve(false); });
      req.on('error',   () => { writeHealthCache(false, 'error');   resolve(false); });
      req.end();
    });
    return healthy;
  } catch {
    writeHealthCache(false, 'error');
    return false;
  }
}

// ---------------------------------------------------------------------------
// Health-probe seam
// ---------------------------------------------------------------------------
//
// `flushQueue` runs the pre-flight health check above before it will call
// `submitBatch`, and that check is the one piece of the flush path a test
// cannot reach: it is a live `node:https` GET, not the global `fetch` that the
// suite stubs, and its verdict is cached on disk for five minutes under
// $OPENA2A_HOME. So the three tests in __tests__/telemetry/contribute.test.ts
// that assert on the stubbed `fetch` were really asserting two things they
// never named — that api.oa2a.org was up, and that the previous run had left a
// `healthy: true` in contribute-health.json. When either was false the probe
// short-circuited the flush, `fetch` was never called, and they failed with
// `expected false to be true`. That is what turned the test matrix red twice on
// main (2026-08-30 macos, 2026-08-31 ubuntu), not shared queue state.
//
// The probe is therefore reached through this one-entry indirection so a test
// can hand `flushQueue` a verdict directly. Nothing on the production path
// changes: the default is `checkRegistryHealth` itself — same URL, same
// 3-second timeout, same 5-minute on-disk cache — and nothing outside the
// suite calls the setter.

export type RegistryHealthProbe = (baseUrl: string) => Promise<boolean>;

let registryHealthProbe: RegistryHealthProbe = checkRegistryHealth;

/**
 * Test seam: replace the pre-flight registry health probe.
 * Pair every call with `_resetRegistryHealthProbe` in an `afterEach` — the
 * binding is module-level and outlives the test that set it.
 */
export function _setRegistryHealthProbe(probe: RegistryHealthProbe): void {
  registryHealthProbe = probe;
}

/** Test seam: restore the production `node:https` probe. */
export function _resetRegistryHealthProbe(): void {
  registryHealthProbe = checkRegistryHealth;
}

// ---------------------------------------------------------------------------
// Retry state — opportunistic backoff for failed submissions
// ---------------------------------------------------------------------------
//
// Retry intervals (checked when a scan runs — no background timers):
//   attempt 1 fail → retry after  5 minutes
//   attempt 2 fail → retry after  1 hour
//   attempt 3 fail → retry after  8 hours
//   attempt 4+ fail → retry after 24 hours (once daily)
//   last attempt more than 7 days ago → drop the events it left (stale)
//
// Until the retry is due, a scan is queued and nothing is sent. The first run
// after that sends every event still queued for its registry.
//
// Stored in ~/.opena2a/contribute-retry.json alongside the queue.
// Completely silent — failure to retry never surfaces to the user.

const RETRY_INTERVALS_MS = [
  5 * 60 * 1000,        // 5 min
  60 * 60 * 1000,       // 1 hour
  8 * 60 * 60 * 1000,   // 8 hours
  24 * 60 * 60 * 1000,  // 24 hours (daily cap)
];
const STALE_AFTER_MS = 7 * 24 * 60 * 60 * 1000; // 7 days → drop the queued events

interface RetryState {
  lastAttemptAt: string;
  nextRetryAt: string;
  retryCount: number;
}

function getRetryStatePath(): string {
  const os = require('os');
  const path = require('path');
  const home = process.env.OPENA2A_HOME || path.join(os.homedir(), '.opena2a');
  return path.join(home, 'contribute-retry.json');
}

function readRetryState(): RetryState | null {
  try {
    const { readFileSync, existsSync } = require('fs');
    const p = getRetryStatePath();
    if (!existsSync(p)) return null;
    return JSON.parse(readFileSync(p, 'utf-8'));
  } catch {
    return null;
  }
}

function writeRetryState(state: RetryState): void {
  try {
    const { writeFileSync, mkdirSync } = require('fs');
    const path = require('path');
    const p = getRetryStatePath();
    mkdirSync(path.dirname(p), { recursive: true });
    writeFileSync(p, JSON.stringify(state, null, 2) + '\n', { mode: 0o600 });
  } catch { /* Non-fatal */ }
}

function clearRetryState(): void {
  try {
    const { rmSync, existsSync } = require('fs');
    const p = getRetryStatePath();
    if (existsSync(p)) rmSync(p);
  } catch { /* Non-fatal */ }
}

/** True when the last attempt is so old that the events it left are no longer useful. */
function isStale(state: RetryState): boolean {
  return Date.now() - new Date(state.lastAttemptAt).getTime() > STALE_AFTER_MS;
}

/** True while a failed submission is waiting for its next retry time. */
function isBackingOff(state: RetryState): boolean {
  return Date.now() < new Date(state.nextRetryAt).getTime();
}

function recordFailure(previousState: RetryState | null): void {
  const retryCount = (previousState?.retryCount ?? 0) + 1;
  const intervalIndex = Math.min(retryCount - 1, RETRY_INTERVALS_MS.length - 1);
  const delayMs = RETRY_INTERVALS_MS[intervalIndex];

  writeRetryState({
    lastAttemptAt: new Date().toISOString(),
    nextRetryAt: new Date(Date.now() + delayMs).toISOString(),
    retryCount,
  });
}

// ---------------------------------------------------------------------------
// Submit: queue + flush
// ---------------------------------------------------------------------------

/** The contributor token of a batch sent without the stored setting: the same word for everyone. */
const ONE_OFF_TOKEN = 'anonymous';

/**
 * Send one batch holding only `event`, for a run the user shared with
 * `--contribute` while the stored setting is not on. It writes no salt, no
 * queue entry and no retry state. Events already queued stay where
 * they are, since a batch that held them would tie them to this run.
 */
async function sendOneOff(event: ContributionEvent, url: string, verbose?: boolean): Promise<void> {
  const batch: ContributionBatch = {
    contributorToken: ONE_OFF_TOKEN,
    events: [event],
    submittedAt: new Date().toISOString(),
  };
  const ok = await submitBatch(batch, url, false);
  if (verbose) {
    process.stderr.write(ok
      ? '  Shared the summary of this scan with the OpenA2A Registry.\n'
      : '  The summary of this scan was not shared: the OpenA2A Registry did not accept it or could not be reached.\n');
  }
}

/**
 * Share a scan result. With the stored setting on: queue it for `registryUrl`
 * and send it in the same run, with any event an earlier failed send left for
 * that registry. While a failed send is backing off, the event is queued only.
 * Without the stored setting, send this one event (`sendOneOff`).
 * Callers check consent first: nothing here asks for it. The CLI's caller
 * ignores an error from here.
 */
export async function queueAndMaybeFlush(
  event: ContributionEvent,
  registryUrl?: string,
  verbose?: boolean,
): Promise<void> {
  const registry = normalizeRegistryUrl(registryUrl);
  if (isContributeEnabled() !== true) {
    await sendOneOff(event, registry, verbose);
    return;
  }
  let retryState = readRetryState();

  // Before this run's event is queued, so that it is not dropped with them.
  if (retryState && isStale(retryState)) {
    removeFromQueue(queuedFor(registry, event.tool));
    clearRetryState();
    retryState = null;
  }

  queueEvent(event, registry);

  if (retryState && isBackingOff(retryState)) return;
  await flushQueue(registry, verbose, event.tool);
}

/**
 * Send the events `tool` queued for `registryUrl` to that registry. Events of
 * another tool, or recorded for another registry, are neither sent nor removed.
 *
 * Pre-flight: checks GET /health before attempting submission.
 * If registry is unhealthy/unreachable: records failure immediately
 * (no wasted network attempt, backoff still advances).
 *
 * On success: removes the events that were sent, and the retry state.
 * On failure: records retry state with backoff interval.
 * Returns true if submission succeeded (or there was nothing to send).
 */
export async function flushQueue(
  registryUrl?: string,
  verbose?: boolean,
  tool: string = TOOL,
): Promise<boolean> {
  const url = normalizeRegistryUrl(registryUrl);

  const queued = queuedFor(url, tool);
  if (queued.length === 0) {
    clearRetryState(); // Nothing to send — no need to retry
    return true;
  }

  // Pre-flight health check — skip submission if registry is down.
  // Goes through the seam above so the suite can supply a verdict instead of
  // depending on the live registry and the on-disk cache.
  const healthy = await registryHealthProbe(url);
  if (!healthy) {
    recordFailure(readRetryState());
    return false;
  }

  const priorState = readRetryState();
  const success = await submitBatch(buildBatch(queued), url, verbose);

  if (success) {
    removeFromQueue(queued);
    clearRetryState();
  } else {
    // Record failure silently — next scan will check the retry schedule
    recordFailure(priorState);
  }

  return success;
}

// ---------------------------------------------------------------------------
// Legacy compatibility exports (used by existing code)
// ---------------------------------------------------------------------------

/** @deprecated Use buildScanEvent + queueAndMaybeFlush instead. */
export function buildContributionPayloadFromDir(
  packageName: string,
  directory: string,
  findings: SecurityFinding[],
): ContributionEvent {
  return buildScanEvent(packageName, directory, findings, 0);
}

/** @deprecated Use flushQueue instead. */
export async function submitContribution(
  payload: ContributionEvent,
  registryUrl?: string,
): Promise<{ success: boolean; scanId?: string; error?: string }> {
  queueEvent(payload, registryUrl);
  const ok = await flushQueue(registryUrl, false, payload.tool);
  return { success: ok };
}

/** @deprecated Kept for backward compat. */
export const generateContributorToken = getContributorToken;
