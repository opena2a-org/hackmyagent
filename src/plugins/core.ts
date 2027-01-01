export const VERSION = '0.1.0';

import { hasPolicy } from '@opena2a/aim-core';
import type { AIMCore } from '@opena2a/aim-core';
import type { ProjectStore } from '../store/project-store';
import type { Evidence, Rationale, ConceptId } from '../types/finding-evidence';

// --- Plugin Interface ---

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface Finding {
  /** Unique finding ID (e.g., "CRED-001", "SIGN-002") */
  id: string;
  /** Human-readable title */
  title: string;
  /** Detailed description */
  description: string;
  /** Severity level */
  severity: Severity;
  /** File path where the finding was detected (if applicable) */
  filePath?: string;
  /** Line number (if applicable) */
  line?: number;
  /** OASB control ID (e.g., "1.1", "2.3") */
  oasbControl?: string;
  /** Whether this finding can be auto-fixed */
  autoFixable: boolean;
  /**
   * Structured evidence (positive | absence | mixed). Optional in v0.21.x;
   * mandatory in v0.22+. See `src/types/finding-evidence.ts`.
   */
  evidence?: Evidence;
  /** Plain-English rationale grounded in the evidence. Optional in v0.21.x. */
  rationale?: Rationale;
  /** Tag for an unfamiliar primitive the fix recommends (renderer dedupes per scan). */
  concept?: ConceptId;
}

/**
 * Why a fix did not write a file it computed a change for: `filesystem`, the
 * write was tried and refused; `refused`, the caller's `beforeWrite` said no;
 * `uncontained`, the path does not resolve to a place inside the directory
 * being fixed (a link that leaves it, a link that points at nothing).
 */
export type WriteFailureKind = 'filesystem' | 'refused' | 'uncontained';

/**
 * What a fix did to a file it declined one write into: signed it, or pinned
 * its hash where there was no identity to sign with.
 */
export type OtherWrite = 'signed' | 'hash-pinned';

export interface FixOptions {
  /** Run in dry-run mode (show what would change without applying) */
  dryRun?: boolean;
  /** Path to the agent/bot directory */
  agentDir?: string;
  /** Interactive mode — prompt before each fix */
  interactive?: boolean;
  /**
   * Told of each file a fix computed a change for and could not write, with
   * the reason. `fix-all` prints each one as FIX-WRITE-FAILED, the way
   * `secure --fix` does; the finding the write would have removed stays
   * outstanding. `kind` says who refused: the filesystem, the caller's
   * `beforeWrite`, or the fix itself because the write would not stay inside
   * the directory being fixed.
   */
  onWriteFailed?: (filePath: string, reason: string, kind?: WriteFailureKind) => void;
  /**
   * Told of each file a fix judged and chose not to make a write into, with
   * what to change by hand so that the fix can make it. That write was not
   * attempted; its finding stays outstanding. Told when the fix ends, so
   * `written` is what the run did to the file all the same, for another
   * finding (in a dry run: what it would do): undefined where no step of the
   * run writes the file. `fix-all` prints each one, in a dry run too.
   */
  onNotWritten?: (filePath: string, reason: string, written?: OtherWrite) => void;
  /**
   * Asked before each file a fix writes, with the path the write lands on: a
   * link is resolved first, so this is the file itself and never a link to it.
   * Resolves to null when the write may go ahead: the caller's backup holds a
   * copy of the file, or records that the file did not exist. Resolves to the
   * reason when it may not; the file is then not written, and is passed to
   * `onWriteFailed` with that reason, so its finding stays outstanding.
   * `fix-all` passes it to Credential Protection, so `rollback` can undo that
   * step. Absent: every write goes ahead. Not asked in a dry run.
   */
  beforeWrite?: (filePath: string) => Promise<string | null>;
  /**
   * False when the caller lets a fix write only files the plugin itself names
   * and writes, one at a time. A step whose files another package writes and
   * names only afterwards (secretless-ai's `init`) then does not run, and its
   * findings stay outstanding: nothing could report a refused write in it, or
   * hand its files to a backup before they change. `fix-all` passes false.
   * Absent: such a step runs.
   */
  externalWrites?: boolean;
}

export interface Remediation {
  /** Finding ID that was remediated */
  findingId: string;
  /** What was done */
  description: string;
  /** Files modified */
  filesModified: string[];
  /** Whether a rollback is available */
  rollbackAvailable: boolean;
  /**
   * The findings this remediation removed, by file and line. When present,
   * only these count as fixed: a finding with the same id in a file the fix
   * did not change, or on a line it left as it was, stays outstanding.
   * Absent: every auto-fixable finding with `findingId` counts as fixed.
   */
  resolved?: Array<{ filePath: string; line?: number }>;
}

/**
 * Whether `finding` is fixed by one of `remediations`. A remediation that
 * lists what it `resolved` fixes only those; one that does not fixes every
 * auto-fixable finding with its id. A finding that is not auto-fixable is
 * never fixed: a remediation records an attempt, not a resolution.
 */
export function findingResolved(finding: Finding, remediations: readonly Remediation[]): boolean {
  if (!finding.autoFixable) return false;
  return remediations.some((r) =>
    r.findingId === finding.id
    && (r.resolved === undefined
      || r.resolved.some((x) =>
        x.filePath === finding.filePath && (x.line === undefined || x.line === finding.line))));
}

export interface PluginStatus {
  /** Plugin name */
  name: string;
  /** Plugin version */
  version: string;
  /** Whether the plugin is active and monitoring */
  active: boolean;
  /** Current findings count */
  findingsCount: number;
  /** Last scan timestamp */
  lastScan?: string;
}

export interface PluginMetadata {
  /** Plugin npm package name */
  packageName: string;
  /** Human-readable display name */
  displayName: string;
  /** Short description */
  description: string;
  /** Plugin version */
  version: string;
  /** Finding IDs this plugin addresses */
  findings: string[];
  /** Score improvement when all findings are fixed */
  scoreImprovement: number;
}

/**
 * The contract every OpenA2A security plugin implements.
 * Each plugin works standalone (no aim-core required).
 * When aim-core is provided, plugins gain identity-aware audit logging and a
 * capability policy check before each fix step (see `fixAllowedByPolicy`).
 */
export interface OpenA2APlugin {
  /** Plugin metadata */
  readonly metadata: PluginMetadata;

  /** Initialize the plugin, optionally with aim-core integration */
  init(options?: PluginInitOptions): Promise<void>;

  /** Scan the agent directory and return findings */
  scan(agentDir: string): Promise<Finding[]>;

  /** Fix findings in the agent directory */
  fix(agentDir: string, options?: FixOptions): Promise<Remediation[]>;

  /** Get current plugin status */
  status(): Promise<PluginStatus>;

  /** Start background monitoring (if supported) */
  monitor?(): Promise<void>;

  /** Stop background monitoring and clean up */
  stop?(): Promise<void>;

  /** Uninstall the plugin and revert changes */
  uninstall?(agentDir: string): Promise<void>;
}

export interface PluginInitOptions {
  /** Optional aim-core instance for identity-aware features */
  aimCore?: AIMCore;
  /**
   * The user store for the project being fixed (#534). The only source of a
   * path for private material: a plugin that needs one reads it from here and
   * never derives it from `agentDir`. Absent for callers that predate it;
   * plugins then resolve it themselves with `resolveProjectStore(agentDir)`.
   */
  store?: ProjectStore;
  /** Plugin-specific configuration */
  config?: Record<string, unknown>;
}

// --- Capability Policy ---

/**
 * The capability a plugin's fix step asks the AIM policy for. Every built-in
 * fix writes into the project, so that is what a policy rule allows or denies.
 */
export const FIX_CAPABILITY = 'file:write';

/**
 * Whether the AIM capability policy lets `plugin` run its fix step.
 *
 * Without aim-core, or without a `policy.yaml` in its data directory, nothing
 * is restricted: aim-core's built-in default denies everything, and applying
 * that to a user who never wrote a policy would stop every `--with-aim` fix.
 * A denial is written to the audit log, so a fix that did not run is on record.
 */
export function fixAllowedByPolicy(
  aimCore: AIMCore | undefined,
  plugin: string,
  agentDir: string,
): boolean {
  if (!aimCore || !hasPolicy(aimCore.getDataDir())) return true;
  if (aimCore.checkCapability(FIX_CAPABILITY, plugin)) return true;
  aimCore.logEvent({
    plugin,
    action: 'fix.denied',
    target: agentDir,
    result: 'denied',
    metadata: { capability: FIX_CAPABILITY },
  });
  return false;
}

// --- Plugin Registry ---

export interface PluginRegistryEntry {
  /** Plugin metadata */
  metadata: PluginMetadata;
  /** Factory function to create the plugin */
  create: () => OpenA2APlugin;
}

const registry = new Map<string, PluginRegistryEntry>();

/** Register a plugin with the global registry. Throws if already registered. */
export function registerPlugin(entry: PluginRegistryEntry): void {
  const key = entry.metadata.packageName;
  if (registry.has(key)) {
    throw new Error(`Plugin "${key}" is already registered. Use clearRegistry() first to re-register.`);
  }
  registry.set(key, entry);
}

/** Get a registered plugin by package name */
export function getPlugin(packageName: string): PluginRegistryEntry | undefined {
  return registry.get(packageName);
}

/** List all registered plugins */
export function listPlugins(): PluginRegistryEntry[] {
  return Array.from(registry.values());
}

/** Clear the registry (for testing) */
export function clearRegistry(): void {
  registry.clear();
}
