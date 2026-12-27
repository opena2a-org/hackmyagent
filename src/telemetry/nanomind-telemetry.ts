/**
 * NanoMind Classification Telemetry
 *
 * Posts anonymous classification stats to the Registry's NanoMind
 * telemetry endpoint. This feeds the intelligence loop: aggregated
 * stats show which content types and classifications are most common,
 * enabling targeted model improvements.
 *
 * Endpoint:  POST api.oa2a.org/api/v1/nanomind/telemetry
 *
 * PRIVACY: Only toolId (hackmyagent@<version>), timestamp, and each
 * stat's content type, content hash (SHA-256), classification,
 * confidence, verdict, and model version are sent. The posted body is
 * exactly:
 *   { toolId, stats: [{ contentType, contentHash, classification,
 *     confidence, verdict, modelVersion, timestamp }] }
 * where toolId is `hackmyagent@<version>` and timestamp is the ISO 8601
 * time the batch is posted, set per stat. No file paths, no source
 * code, no raw content, no PII.
 *
 * Respects the same contribute.enabled opt-in as scan contributions, and the
 * same per-run switches: a run with `--no-contribute`, or with `--ci` and no
 * `--contribute`, sends none (withholdClassificationStatsForRun).
 */

import { createHash } from 'node:crypto';
import { VERSION } from '../index.js';
import { isContributeEnabled } from './opt-in.js';

const DEFAULT_REGISTRY_URL = 'https://api.oa2a.org';
const TELEMETRY_ENDPOINT = '/api/v1/nanomind/telemetry';
const SUBMIT_TIMEOUT_MS = 5000;
const MAX_BATCH_SIZE = 100;

export interface ClassificationStat {
  contentType: string;   // skill, soul, mcp_tool, system_prompt, etc.
  contentHash: string;   // SHA-256 of content (computed locally)
  classification: string; // benign, suspicious, malicious
  confidence: number;
  verdict: string;       // pass, warn, fail
  modelVersion: string;
}

// In-memory queue to batch telemetry submissions
let queue: ClassificationStat[] = [];

// Set once by withholdClassificationStatsForRun, never cleared.
let withheldForRun = false;

/**
 * Turn classification stats off for the rest of this process, whatever the
 * stored setting says: nothing more is queued, and the next flush empties
 * the queue without posting it.
 */
export function withholdClassificationStatsForRun(): void {
  withheldForRun = true;
}

/**
 * Hash content for telemetry (privacy-preserving identifier).
 * Only the hash is sent, never the content itself.
 */
export function hashContent(content: string): string {
  return createHash('sha256').update(content).digest('hex');
}

/**
 * Derive verdict from classification + confidence.
 */
function deriveVerdict(classification: string, confidence: number): string {
  if (classification === 'malicious' && confidence > 0.7) return 'fail';
  if (classification === 'suspicious' || (classification === 'malicious' && confidence <= 0.7)) return 'warn';
  return 'pass';
}

/**
 * Queue a classification result for telemetry submission.
 * Call this after every NanoMind classification during a scan.
 */
export function queueClassificationStat(
  contentType: string,
  content: string,
  classification: string,
  confidence: number,
  modelVersion: string,
): void {
  if (withheldForRun || !isContributeEnabled()) return;

  queue.push({
    contentType,
    contentHash: hashContent(content),
    classification,
    confidence,
    verdict: deriveVerdict(classification, confidence),
    modelVersion,
  });
}

/**
 * Submit queued telemetry to the Registry: `registryUrl`, else the one
 * `REGISTRY_URL` names, as for the scan a command shares, else the default.
 * Call after scan completes. Non-blocking, best-effort.
 */
export async function flushNanoMindTelemetry(
  registryUrl?: string,
  verbose?: boolean,
): Promise<boolean> {
  if (queue.length === 0) return true;
  if (withheldForRun || !isContributeEnabled()) {
    queue = [];
    return true;
  }

  const batch = queue.splice(0, MAX_BATCH_SIZE);
  const url = (registryUrl || process.env.REGISTRY_URL || DEFAULT_REGISTRY_URL) + TELEMETRY_ENDPOINT;

  try {
    const resp = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        toolId: `hackmyagent@${VERSION}`,
        stats: batch.map(s => ({
          contentType: s.contentType,
          contentHash: s.contentHash,
          classification: s.classification,
          confidence: s.confidence,
          verdict: s.verdict,
          modelVersion: s.modelVersion,
          timestamp: new Date().toISOString(),
        })),
      }),
      signal: AbortSignal.timeout(SUBMIT_TIMEOUT_MS),
    });

    if (verbose) {
      const body = await resp.json().catch(() => ({}));
      process.stderr.write(
        `NanoMind telemetry: ${resp.status} (${(body as Record<string, unknown>).accepted ?? 0}/${batch.length} accepted)\n`,
      );
    }

    return resp.ok;
  } catch {
    // Non-fatal: telemetry failure should never affect scan results
    if (verbose) {
      process.stderr.write('NanoMind telemetry: submission failed (network error)\n');
    }
    return false;
  }
}

/**
 * Flush at a command's settlement point (#655). `outboundAllowed` is the
 * settled run's own outbound decision: a withheld run posts nothing and
 * keeps its queue, so the next run in this process whose outcome allows
 * outbound records flushes it. Resolves false when withheld.
 */
export async function settleNanoMindTelemetry(
  outboundAllowed: boolean,
  registryUrl?: string,
  verbose?: boolean,
): Promise<boolean> {
  if (!outboundAllowed) return false;
  return flushNanoMindTelemetry(registryUrl, verbose);
}

/**
 * Get the current queue size (for testing/debugging).
 */
export function getTelemetryQueueSize(): number {
  return queue.length;
}

/**
 * Clear the queue without submitting (for testing).
 */
export function clearTelemetryQueue(): void {
  queue = [];
}
