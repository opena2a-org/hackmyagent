/**
 * hackmyagent detect — Shadow AI Agent Audit
 *
 * Discovers AI agents running on this machine, MCP servers configured
 * across all platforms, local LLM processes, and AI config files in the
 * current project. Reports governance posture and risk classification.
 *
 * Design mirrors opena2a detect but is self-contained within HMA and uses
 * HMA's own SoulScanner for governance scoring.
 */

import { execSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import { SoulScanner, GOVERNANCE_FILES } from '../soul';
import type { SoulScanResult } from '../soul';
import { clampScoreToVerdictBand, clampDisclosure, isFailDirection } from '../ui/verdict-band';
import { citationTarget as safeCitationTarget, citationPath } from '../ui/shell-quote';
import { credentialValueMarker } from '../types/credential-format';
import { escapePathForDisplay, escapeForDisplay, escapeJsonDisplayHazards } from '../ui/display-safe';
import { findPermissionGrant } from './permission-grant';
import { PROCESS_LIST_MAX_BYTES } from './process-list';
import { deriveCheckVerdict, fullCoverage, unmeasuredBanner, coverageJson, unmeasured, EXIT_UNMEASURED } from '../check/verdict';
import { readStaysInsideTree } from '../hardening/contain';
import { withheldLinkRecords, withheldLinkLines } from '../hardening/withheld-links';
import type { WithheldLink } from '../hardening/coverage-ledger';
import { CLI_PREFIX, rebrandOpena2aCitations } from '../cli-prefix';
import {
  ASSISTANTS,
  ASSISTANTS_IN_CONFIG_PROBE_ORDER,
  ASSISTANT_MCP_KEYS,
  ASSISTANT_PROJECT_MCP_FILES,
  assistantProjectFiles,
  CLAUDE_CODE,
  CLAUDE_DESKTOP_WINDOWS_MCP_FILE,
  CLAUDE_DIR,
  CLAUDE_PROJECT_MCP_FILE,
} from '../assistants';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface DetectOptions {
  targetDir: string;
  ci?: boolean;
  format?: string;
  verbose?: boolean;
  exportCsv?: string;
  /**
   * The version of the tool that runs the scan. When given, `--json` carries
   * it as `hackmyagentVersion` and every `--export-csv` row carries it in the
   * last column, `Tool Version`, so an inventory names what produced it.
   */
  toolVersion?: string;
  /**
   * How many directory levels below `targetDir` are searched for agent
   * projects. `0` scans the target alone, which is the 0.32.0 behaviour.
   * Default `DEFAULT_PROJECT_DEPTH`.
   */
  depth?: number;
  /**
   * List every agent project under the target even when the target is one
   * itself. Without it a target that is a project renders its own report and
   * names the projects below it; the default at a workspace root or a home
   * directory is the list.
   */
  workspace?: boolean;
  /**
   * Called with the single-project result and how long its scan took, once
   * the scan has run. Not called for a workspace listing or an unreadable
   * target. `detect --contribute` builds its event from it.
   */
  onResult?: (result: DetectResult, scanMs: number) => void;
}

export type RiskLevel = 'critical' | 'high' | 'medium' | 'low';

export interface DetectedAgent {
  name: string;
  /** Present for a running agent only. */
  pid?: number;
  /**
   * `running`: a process on this machine matched `AGENT_PATTERNS`.
   * `installed`: no process, but a config the tool owns is present — a
   * project AI config (`.cursorrules`, `CLAUDE.md`, ...) or a machine-wide
   * MCP config (`~/.cursor/mcp.json`, ...). An agent that is not running
   * at scan time still has its rules, its servers and its credentials in the
   * tree, and the governance question applies to it the same way; deriving
   * the list from processes alone made the ungoverned finding disappear
   * whenever the developer had closed the tool.
   */
  state: 'running' | 'installed';
  /** `process` for a running agent; the config path that evidences an installed one. */
  source: string;
  category: 'ai-assistant' | 'local-llm' | 'ai-plugin';
  identityStatus: 'identified' | 'no identity';
  governanceStatus: 'governed' | 'no governance';
  risk: RiskLevel;
}

export interface DetectedMcpServer {
  name: string;
  transport: 'stdio' | 'sse' | 'unknown';
  source: string;
  verified: boolean;
  capabilities: string[];
  risk: RiskLevel;
}

export interface AiConfigFile {
  file: string;
  tool: string;
  risk: RiskLevel;
  details: string;
  /**
   * Where in the file the risk was established, and what said so (#299).
   *
   * Present exactly when `risk` is not `low`. `text` is the matched line,
   * redacted and length-capped, and is populated for a permission grant only —
   * the credential branch reports the KEY it matched and never the value, so
   * the report cannot become the place a secret gets copied to.
   */
  evidence?: { line?: number; token: string; text?: string; reason?: string; fix?: string };
}

export interface IdentitySummary {
  soulFiles: number;
  capabilityPolicies: number;
  totalAgents: number;
  /**
   * The governance document `scan-soul` actually measured, or null when
   * there is none (#303).
   *
   * `soulFiles` counts `SOUL.md` alone, while `SoulScanner.GOVERNANCE_FILES`
   * accepts nine names including `CLAUDE.md` and `.cursorrules`. Every
   * consumer that asked `soulFiles === 0` to mean "this project has no
   * governance" was therefore wrong for eight of them, and `detect` printed
   * "No SOUL.md governance file in this project" over a file it had just
   * scored. This is the field to ask instead; `soulFiles` still means what
   * it always meant.
   */
  governanceFile: string | null;
}

export interface Finding {
  severity: RiskLevel;
  category: string;
  title: string;
  detail: string;
  whyItMatters: string;
  /**
   * The command that fixes this finding, and nothing else: a reader or an
   * agent may paste it into a shell. `null` when the fix is a change only a
   * person can make, such as narrowing one permission entry. A sentence pasted
   * into a shell is not inert — the first word runs as a program and a `>` in
   * it creates a file — so words never go in this field.
   */
  remediation: string | null;
  /**
   * The fix in words: what the command does, or the change to make when there
   * is no command. Renders as body text, never in the command colour.
   */
  remediationNote?: string;
  /**
   * Stable identifier for findings the renderer has to reason about, so it
   * does not have to match on prose. Added for #303: the Path-forward line
   * has to know a governance VIOLATION is outstanding, because that is the
   * one case where adding controls does not move the number.
   */
  code?: 'GOV-VIOLATION' | 'GOV-PROFILE-MARKER';
  /**
   * A command that reproduces the exact trigger this finding cites (#299).
   *
   * Optional because most of `detect`'s findings are about a whole tree — "two
   * agents are ungoverned" has no line to point at, and the house rule is that
   * no Verify beats a Verify that returns something else
   * (`src/ui/verify-command.ts`). It is populated wherever a finding names a
   * `file:line`, and the renderer prints it directly under `Fix:`.
   */
  verify?: string;
}

export interface DetectResult {
  scanTimestamp: string;
  scanDirectory: string;
  summary: {
    totalAgents: number;
    ungoverned: number;
    mcpServers: number;
    localLlms: number;
    aiConfigs: number;
    /**
     * Governance conformance for `scanDirectory`, after the #259
     * verdict-band clamp. Identical to what `scan-soul` reports for the same
     * directory whenever no fail-direction finding forced a clamp (#291).
     */
    governanceScore: number;
    /**
     * `scan-soul`'s reported score for the same directory, before `detect`
     * applies the #259 verdict-band clamp on top (#291).
     *
     * NOT a pre-clamp conformance figure, which is what this said. It is
     * `soul.score`, which `scan-soul` has ALREADY clamped for a #206 HIGH
     * (profileMismatch / markerInvalid) or a #251 violation. The pre-clamp
     * average of applicable-domain percentages is `soul.rawScore`, and it can
     * be far higher: a document that carries every control and then subverts
     * one reports rawScore 100 / score 25, and `governanceRaw` is 25.
     *
     * "Raw" is relative to `detect`'s own clamp and means only that — it is
     * the number `scan-soul` prints, so the two surfaces can be compared
     * without `detect`'s host- and project-level findings in the way (#303).
     */
    governanceRaw: number;
    /** True when a fail-direction finding lowered `governanceScore`. */
    governanceClamped: boolean;
    recoverablePoints: number;
  };
  agents: DetectedAgent[];
  mcpServers: DetectedMcpServer[];
  aiConfigs: AiConfigFile[];
  identity: IdentitySummary;
  findings: Finding[];
}

/**
 * The result of a `detect` run over a directory that holds agent projects
 * below it: a workspace root, a developer's home directory.
 *
 * There is no workspace-level governance score. Governance is a measurement
 * of one document, and a minimum or an average over five of them would be a
 * third number that means nothing (#291). Each entry in `projects` is the
 * full single-directory result for that project, byte-for-byte what
 * `detect <dir>` reports there, so the per-project numbers are the same on
 * both surfaces.
 */
export interface WorkspaceDetectResult {
  scanTimestamp: string;
  scanDirectory: string;
  summary: {
    projects: number;
    /** Projects with at least one critical or high finding. */
    projectsNeedingAction: number;
    totalAgents: number;
    localLlms: number;
    /** Machine-wide MCP servers; each project's own are in `projects[].mcpServers`. */
    mcpServers: number;
    projectMcpServers: number;
    aiConfigs: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  /**
   * The machine inventory as scanned. Governance is a property of a project,
   * so the per-project copies in `projects[].agents` carry the status; the
   * entries here are the raw process rows.
   */
  agents: DetectedAgent[];
  /** Machine-wide servers only. */
  mcpServers: DetectedMcpServer[];
  /** Worst first: by critical, high, medium, low counts, then governance score. */
  projects: DetectResult[];
  /** True when the target itself is one of `projects` (listed as `.`). */
  rootIsProject: boolean;
}

function isProjectMcp(server: Pick<DetectedMcpServer, 'source'>): boolean {
  return server.source.includes('(project)');
}

// ---------------------------------------------------------------------------
// ANSI color helpers (respects NO_COLOR / --no-color)
// ---------------------------------------------------------------------------

function noColorEnabled(): boolean {
  return (
    process.env.NO_COLOR !== undefined ||
    process.env.TERM === 'dumb' ||
    process.argv.includes('--no-color') ||
    // Auto-strip on a non-TTY stdout, matching cli.ts's noColorEnv. `detect`
    // was the only command that respected NO_COLOR / --no-color but not the
    // pipe: `hackmyagent detect > out.txt` wrote 24 raw escape sequences into
    // the file while secure / scan-soul / check all came out clean (#253).
    !process.stdout.isTTY
  );
}

const nc = noColorEnabled();
const c = {
  bold:       nc ? '' : '\x1b[1m',
  dim:        nc ? '' : '\x1b[2m',
  reset:      nc ? '' : '\x1b[0m',
  green:      nc ? '' : '\x1b[32m',
  yellow:     nc ? '' : '\x1b[33m',
  red:        nc ? '' : '\x1b[31m',
  brightRed:  nc ? '' : '\x1b[91m',
  cyan:       nc ? '' : '\x1b[36m',
  white:      nc ? '' : '\x1b[97m',
};

const R = c.reset;
function bold(s: string): string  { return `${c.bold}${s}${R}`; }
function dim(s: string): string   { return `${c.dim}${s}${R}`; }
function green(s: string): string { return `${c.green}${s}${R}`; }
function yellow(s: string): string{ return `${c.yellow}${s}${R}`; }
function red(s: string): string   { return `${c.red}${s}${R}`; }
function brightRed(s: string): string { return `${c.brightRed}${s}${R}`; }
function cyan(s: string): string  { return `${c.cyan}${s}${R}`; }

function riskColor(level: RiskLevel): (s: string) => string {
  switch (level) {
    case 'critical': return brightRed;
    case 'high':     return red;
    case 'medium':   return yellow;
    case 'low':      return green;
  }
}

function riskLabel(level: RiskLevel): string {
  return riskColor(level)(level.toUpperCase());
}

// ── Unified UI helpers (match secure/check visual pattern) ───────────────

const METER_WIDTH = 20;

/** Progress-bar score string matching `displayUnifiedCheck` in cli.ts. */
function scoreMeter(value: number, max: number = 100): string {
  const pct = Math.max(0, Math.min(METER_WIDTH, Math.round((value / max) * METER_WIDTH)));
  const meterColor = value >= 70 ? c.green : value >= 40 ? c.yellow : c.red;
  const filled = '━'.repeat(pct);
  const empty = '━'.repeat(METER_WIDTH - pct);
  return `${meterColor}${filled}${R}${c.dim}${empty}${R} ${meterColor}${c.bold}${value}${R}${c.dim}/${max}${R}`;
}

/** Bolded severity label colored by risk level. */
function sevBadge(level: RiskLevel): string {
  const color = level === 'critical' ? c.brightRed : level === 'high' ? c.red : level === 'medium' ? c.yellow : c.green;
  return `${color}${c.bold}${level.toUpperCase()}${R}`;
}

/** `── Label ────` section divider matching cli.ts. */
function sectionHeader(label: string): string {
  const fill = Math.max(1, 56 - label.length);
  return `  ${c.dim}──${R} ${c.bold}${label}${R} ${c.dim}${'─'.repeat(fill)}${R}`;
}

/**
 * The Fix and Verify lines under a finding, for both the project and the
 * workspace report.
 *
 * Only a command takes the command colour. The note is body text on its own
 * line, so selecting the Fix line copies the command and nothing after it. A
 * finding whose fix is words alone gets its Verify command in the command
 * colour instead, so the one thing styled to be copied is something a shell
 * can run. `palette` is a parameter so a test can see the colour choice even
 * though its stdout is not a terminal.
 */
export function remedyLines(
  f: Pick<Finding, 'remediation' | 'remediationNote' | 'verify'>,
  pipe: string,
  palette: typeof c = c,
): string[] {
  const p = palette;
  const lines: string[] = [];
  if (f.remediation) {
    // The JSON `remediation` keeps `opena2a <verb>`; the printed line names
    // the command the way `secure` prints it (#1111).
    lines.push(`  ${pipe} ${p.cyan}Fix:${p.reset} ${p.cyan}${rebrandOpena2aCitations(f.remediation)}${p.reset}`);
    if (f.remediationNote) lines.push(`  ${pipe} ${f.remediationNote}`);
  } else if (f.remediationNote) {
    lines.push(`  ${pipe} ${p.cyan}Fix:${p.reset} ${f.remediationNote}`);
  }
  if (f.verify) {
    const verifyColor = f.remediation ? p.dim : p.cyan;
    lines.push(`  ${pipe} ${p.dim}Verify:${p.reset} ${verifyColor}${f.verify}${p.reset}`);
  }
  return lines;
}

// ---------------------------------------------------------------------------
// Agent patterns
// ---------------------------------------------------------------------------

const AGENT_PATTERNS: { name: string; category: DetectedAgent['category']; patterns: RegExp[] }[] = [
  // Assistants: one row per record of the assistant table that names a process.
  ...ASSISTANTS.filter((a) => a.processPatterns.length > 0).map((a) => ({
    name: a.name,
    category: 'ai-assistant' as const,
    patterns: a.processPatterns,
  })),
  // Local LLM runtimes
  { name: 'Ollama',      category: 'local-llm', patterns: [/\bollama\b/] },
  { name: 'LM Studio',   category: 'local-llm', patterns: [/lmstudio/i, /LM Studio/] },
  { name: 'LocalAI',     category: 'local-llm', patterns: [/\blocalai\b/i] },
  { name: 'llama.cpp',   category: 'local-llm', patterns: [/llama-server/i, /llama\.cpp/i, /\bllama-cli\b/i] },
  { name: 'vLLM',        category: 'local-llm', patterns: [/\bvllm\b/i] },
  { name: 'Open WebUI',  category: 'local-llm', patterns: [/open-webui/i] },
  { name: 'GPT4All',     category: 'local-llm', patterns: [/\bgpt4all\b/i] },
  { name: 'Jan',         category: 'local-llm', patterns: [/\bjan\.app\b/i, /Jan\.app/] },
];

// ---------------------------------------------------------------------------
// MCP config locations (home-relative)
// ---------------------------------------------------------------------------

// Every assistant's home MCP config, from the assistant table. A `win32`
// entry is relative to %APPDATA% and is read where that is set, below.
const MCP_CONFIG_LOCATIONS: { path: string; label: string; tool: string; rootIsServerMap?: boolean }[] =
  ASSISTANTS.flatMap((a) =>
    a.homeMcpConfigs
      .filter((c) => c.os !== 'win32')
      .map((c) => ({
        path: c.path,
        label: c.label,
        tool: a.name,
        ...(c.rootIsServerMap === undefined ? {} : { rootIsServerMap: c.rootIsServerMap }),
      })),
  );

// The project MCP files whose presence marks a folder as an agent project:
// the three root spellings, and no other. This list decides which report a
// target gets (its own, or the list of the projects below it), so it is kept
// apart from the list of files read and does not grow with the assistant
// table.
const PROJECT_MARKER_MCP_FILES = ['mcp.json', CLAUDE_PROJECT_MCP_FILE, '.mcp/config.json'];

// The project MCP files `detect` reads in a project it scans: the root
// spellings, then every assistant's project MCP config from the assistant
// table.
const PROJECT_MCP_FILES = [
  ...new Set([...PROJECT_MARKER_MCP_FILES, ...ASSISTANT_PROJECT_MCP_FILES]),
];

const HIGH_RISK_CAPABILITIES   = ['execute', 'shell', 'bash', 'terminal', 'run', 'eval'];
const MEDIUM_RISK_CAPABILITIES = ['filesystem', 'file', 'write', 'database', 'db', 'sql', 'network', 'http', 'fetch'];
void HIGH_RISK_CAPABILITIES;
void MEDIUM_RISK_CAPABILITIES;

// ---------------------------------------------------------------------------
// AI config patterns
// ---------------------------------------------------------------------------

const AI_CONFIG_PATTERNS: { files: string[]; tool: string }[] = [
  // Assistants: the instruction and settings files of each record of the
  // assistant table, in the probe order. The findings cite the first file
  // that carries a credential or a grant, so the order is the one this list
  // had before the table: Cursor, Claude Code, then the rest.
  ...ASSISTANTS_IN_CONFIG_PROBE_ORDER.map((a) => ({ files: assistantProjectFiles(a), tool: a.name })).filter(
    (p) => p.files.length > 0,
  ),
  { files: ['langchain.config.js', 'langchain.config.ts'],                         tool: 'LangChain' },
  { files: ['.env.ai', 'ai.config.json', 'ai.config.yml'],                        tool: 'AI Framework' },
];

// ---------------------------------------------------------------------------
// The assistants this command looks for
// ---------------------------------------------------------------------------

/**
 * Every assistant, framework and local runtime `detect` can name: the process
 * list (`AGENT_PATTERNS`), then the machine-wide config list
 * (`MCP_CONFIG_LOCATIONS`), then the project config list
 * (`AI_CONFIG_PATTERNS`), each name once, in list order.
 *
 * Derived from the three tables the scans read, never listed a second time,
 * so a name added to a table is reported as looked for with no other edit.
 * A product none of the tables names is not detected, and the report says so
 * with these names beside its verdict and in `coverage.assistants`.
 */
export function assistantsLookedFor(): string[] {
  return [
    ...new Set([
      ...AGENT_PATTERNS.map((a) => a.name),
      ...MCP_CONFIG_LOCATIONS.map((l) => l.tool),
      ...AI_CONFIG_PATTERNS.map((p) => p.tool),
    ]),
  ];
}

/** The line under a verdict that found nothing to act on: what was looked for. */
export function lookedForLine(): string {
  return `Looked for: ${assistantsLookedFor().join(', ')}. Other assistants are not detected.`;
}

// ---------------------------------------------------------------------------
// Agent project discovery
// ---------------------------------------------------------------------------

/** Levels below the target that `detect` searches for agent projects. */
export const DEFAULT_PROJECT_DEPTH = 4;

/**
 * Directories the walk never enters. Build output and dependency trees hold
 * copies of other people's config files, and none of them is an agent this
 * machine's owner set up. Hidden directories are skipped as a class: every
 * config the per-project scan reads (`.claude/`, `.cursor/`, `.opena2a/`, …)
 * is read relative to the project that owns it, so the walk has no reason to
 * descend into one.
 */
const WALK_SKIP_DIRS = new Set([
  'node_modules', 'dist', 'build', 'out', 'target', 'vendor', 'coverage',
  '__pycache__', 'venv', 'site-packages', 'bower_components', 'tmp',
]);

/** A ceiling on directories visited, so a walk over a home directory ends. */
const WALK_MAX_DIRS = 20_000;

/**
 * The files whose presence makes a directory an agent project: the AI config
 * files, the root MCP files and the governance files the per-project scan
 * reads. An assistant's own project MCP file (`PROJECT_MCP_FILES` beyond the
 * root spellings) is read in a project and is not a marker: a workspace root
 * that holds one still gets the list of the projects below it.
 * Held by __tests__/scanner/detect-workspace-root-assistant-mcp-file.test.ts.
 */
function projectMarkerFiles(): string[] {
  return [
    ...AI_CONFIG_PATTERNS.flatMap((p) => p.files),
    ...PROJECT_MARKER_MCP_FILES,
    ...GOVERNANCE_FILES,
    path.join('.opena2a', 'SOUL.md'),
    path.join('.opena2a', 'policy.yml'),
    path.join('.opena2a', 'policy.yaml'),
    path.join('.opena2a', 'policy.json'),
    'opena2a.policy.yml',
    'opena2a.policy.yaml',
  ];
}

/**
 * Whether `dir` holds at least one file the per-project scan reads.
 *
 * `lstatSync`, not `statSync`: discovery must not be the one probe that
 * follows a link out of the tree (HMA-33 counts every such read). A marker
 * that is a link counts as present by name; whether it may be read is the
 * per-project scan's decision, which withholds and discloses it.
 */
export function isAgentProject(dir: string): boolean {
  for (const marker of projectMarkerFiles()) {
    try {
      const st = fs.lstatSync(path.join(dir, marker));
      if (st.isFile() || st.isSymbolicLink()) return true;
    } catch { /* absent */ }
  }
  return false;
}

/**
 * Every agent project at or below `root`, `maxDepth` levels down, in path
 * order. `root` itself is a candidate at depth 0. Symbolic links are not
 * followed, and a directory that is a project is still descended into: a
 * monorepo's packages carry their own configs.
 */
export function discoverAgentProjects(root: string, maxDepth: number = DEFAULT_PROJECT_DEPTH): string[] {
  const found: string[] = [];
  const queue: { dir: string; depth: number }[] = [{ dir: root, depth: 0 }];
  let visited = 0;

  while (queue.length > 0 && visited < WALK_MAX_DIRS) {
    const { dir, depth } = queue.shift()!;
    visited++;
    if (isAgentProject(dir)) found.push(dir);
    if (depth >= maxDepth) continue;

    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue; // unreadable: nothing below it is measured, and nothing is claimed
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      // `isDirectory()` is false for a symlink, so linked trees are not followed.
      if (!entry.isDirectory()) continue;
      if (entry.name.startsWith('.') || WALK_SKIP_DIRS.has(entry.name)) continue;
      queue.push({ dir: path.join(dir, entry.name), depth: depth + 1 });
    }
  }

  return found;
}

// ---------------------------------------------------------------------------
// MCP capability inference
// ---------------------------------------------------------------------------

const CAPABILITY_DESCRIPTIONS: Record<string, string> = {
  'filesystem':     'Can read and write files on your machine',
  'shell-access':   'Can run any command on your computer',
  'database':       'Can read and modify your database',
  'network':        'Can make requests to external services',
  'browser':        'Can control a web browser and visit pages',
  'source-control': 'Can read and push code to your repositories',
  'messaging':      'Can send messages on your behalf',
  'payments':       'Can access payment and billing systems',
  'cloud-services': 'Can access your cloud infrastructure',
  'unknown':        'Capabilities not determined',
};

function capabilityDescription(cap: string): string {
  return CAPABILITY_DESCRIPTIONS[cap] ?? cap;
}

function inferMcpCapabilities(name: string, config: Record<string, unknown>): string[] {
  const caps: string[] = [];
  const nameLower = name.toLowerCase();
  const args = Array.isArray(config.args) ? config.args.map(String) : [];
  const command = typeof config.command === 'string' ? config.command : '';
  const combined = `${nameLower} ${command} ${args.join(' ')}`.toLowerCase();

  if (/filesys|file|fs\b/.test(combined))                  caps.push('filesystem');
  if (/shell|bash|terminal|exec/.test(combined))            caps.push('shell-access');
  if (/database|db|sql|postgres|mysql|sqlite/.test(combined)) caps.push('database');
  if (/network|http|fetch|curl|api/.test(combined))         caps.push('network');
  if (/browser|playwright|puppeteer|selenium/.test(combined)) caps.push('browser');
  if (/git\b|github|gitlab/.test(combined))                 caps.push('source-control');
  if (/slack|email|discord|teams/.test(combined))           caps.push('messaging');
  if (/stripe|payment|billing/.test(combined))              caps.push('payments');
  if (/supabase|firebase|cloud/.test(combined))             caps.push('cloud-services');

  if (caps.length === 0) caps.push('unknown');
  return caps;
}

function classifyMcpRisk(capabilities: string[], transport: string): RiskLevel {
  if (capabilities.includes('shell-access')) return 'critical';
  if (transport === 'sse' && (capabilities.includes('database') || capabilities.includes('payments'))) {
    return 'critical';
  }
  if (capabilities.includes('database') || capabilities.includes('payments')) return 'high';
  if (capabilities.includes('network') || capabilities.includes('filesystem')) return 'medium';
  return 'medium';
}

// ---------------------------------------------------------------------------
// Process scanning
// ---------------------------------------------------------------------------

/**
 * Set when the last `scanProcesses()` call could not read the process list.
 *
 * Module-scoped rather than a return-shape change because `scanProcesses` is
 * exported and called from tests and other surfaces; the caller that needs it
 * reads it immediately after the call, on the same synchronous path.
 */
let processScanFailed = false;

/** Whether the last `scanProcesses()` call failed to read the process list. */
export function didProcessScanFail(): boolean {
  return processScanFailed;
}

export function scanProcesses(psOutput?: string): DetectedAgent[] {
  processScanFailed = false;
  let output: string;
  if (psOutput !== undefined) {
    output = psOutput;
  } else {
    try {
      output = execSync('ps aux', { encoding: 'utf-8', timeout: 5000, maxBuffer: PROCESS_LIST_MAX_BYTES });
    } catch {
      // The process surface could not be read. Returning `[]` here is
      // indistinguishable from "looked and found nothing", and a caller that
      // counts this as an examined surface reports a measured PASS over a
      // surface it never saw — the exact pathology `Coverage` exists to
      // prevent. `processScanFailed` is how the caller tells the difference.
      processScanFailed = true;
      return [];
    }
  }

  const lines = output.split('\n');
  const agents: DetectedAgent[] = [];
  const seen = new Set<string>();

  for (const line of lines) {
    for (const agent of AGENT_PATTERNS) {
      if (seen.has(agent.name)) continue;
      if (!agent.patterns.some((p) => p.test(line))) continue;

      const parts = line.trim().split(/\s+/);
      const pid = parseInt(parts[1], 10);
      if (isNaN(pid)) continue;

      agents.push({
        name: agent.name,
        pid,
        state: 'running',
        source: 'process',
        category: agent.category,
        identityStatus: 'no identity',
        governanceStatus: 'no governance',
        risk: agent.category === 'local-llm' ? 'medium' : 'high',
      });
      seen.add(agent.name);
    }
  }

  return agents;
}

function installedAgent(name: string, source: string, category: DetectedAgent['category'] = 'ai-assistant'): DetectedAgent {
  return {
    name,
    state: 'installed',
    source,
    category,
    identityStatus: 'no identity',
    governanceStatus: 'no governance',
    risk: category === 'local-llm' ? 'medium' : 'high',
  };
}

/**
 * Agents evidenced by a machine-wide tool config, whether or not the tool is
 * running. One entry per tool name; the first config found is the source.
 */
export function scanInstalledAgents(): DetectedAgent[] {
  const home = os.homedir();
  const agents: DetectedAgent[] = [];
  const seen = new Set<string>();
  const candidates: { file: string; tool: string; label: string }[] = [
    ...MCP_CONFIG_LOCATIONS.map((loc) => ({ file: path.join(home, loc.path), tool: loc.tool, label: `~/${loc.path}` })),
    { file: path.join(home, CLAUDE_DIR, CLAUDE_PROJECT_MCP_FILE), tool: CLAUDE_CODE.name, label: `~/${CLAUDE_DIR}/${CLAUDE_PROJECT_MCP_FILE}` },
  ];
  if (process.env.APPDATA) {
    candidates.push({
      file: path.join(process.env.APPDATA, CLAUDE_DESKTOP_WINDOWS_MCP_FILE),
      tool: 'Claude Desktop',
      label: `%APPDATA%/${CLAUDE_DESKTOP_WINDOWS_MCP_FILE}`,
    });
  }
  for (const c of candidates) {
    if (seen.has(c.tool)) continue;
    try {
      if (!fs.statSync(c.file).isFile()) continue;
    } catch { continue; }
    agents.push(installedAgent(c.tool, c.label));
    seen.add(c.tool);
  }
  return agents;
}

/** Agents evidenced by a project's own AI config files. */
function agentsFromConfigs(configs: readonly AiConfigFile[]): DetectedAgent[] {
  const agents: DetectedAgent[] = [];
  const seen = new Set<string>();
  for (const cfg of configs) {
    if (seen.has(cfg.tool)) continue;
    const category: DetectedAgent['category'] =
      cfg.tool === 'LangChain' || cfg.tool === 'AI Framework' ? 'ai-plugin' : 'ai-assistant';
    agents.push(installedAgent(cfg.tool, cfg.file, category));
    seen.add(cfg.tool);
  }
  return agents;
}

/**
 * One row per agent name. A running entry outranks an installed one for the
 * same tool, and among installed entries the first source wins.
 */
export function mergeAgents(...lists: readonly (readonly DetectedAgent[])[]): DetectedAgent[] {
  const byName = new Map<string, DetectedAgent>();
  for (const list of lists) {
    for (const agent of list) {
      const existing = byName.get(agent.name);
      if (!existing || (existing.state === 'installed' && agent.state === 'running')) {
        byName.set(agent.name, { ...agent });
      }
    }
  }
  return [...byName.values()];
}

// ---------------------------------------------------------------------------
// MCP config parsing
// ---------------------------------------------------------------------------

/**
 * The server maps of a parsed MCP config: the map under EVERY key some
 * assistant keeps its servers under (`ASSISTANT_MCP_KEYS`), in that order.
 *
 * Which key holds the map is the assistant's choice, and one file can carry
 * more than one: taking the first key that was present listed no server for
 * a file with an empty map under one key beside a populated map under the
 * other, while `secure` read both. A value that is not a map (a string, a
 * list) contributes nothing and does not hide the map under another key.
 *
 * A file that carries none of the keys is read as one server map when
 * `rootIsServerMap` allows it, as before.
 */
function mcpServerMaps(config: unknown, rootIsServerMap: boolean): Record<string, unknown>[] {
  const isMap = (v: unknown): v is Record<string, unknown> =>
    typeof v === 'object' && v !== null && !Array.isArray(v);
  if (!isMap(config)) return [];
  const present = ASSISTANT_MCP_KEYS.filter((key) => config[key] !== undefined && config[key] !== null);
  if (present.length === 0) return rootIsServerMap ? [config] : [];
  return present.map((key) => config[key]).filter(isMap);
}

export function parseMcpConfig(filePath: string, label: string, rootIsServerMap = true): DetectedMcpServer[] {
  try {
    const content = fs.readFileSync(filePath, 'utf-8');
    const config = JSON.parse(content);
    const servers: DetectedMcpServer[] = [];

    const entries = mcpServerMaps(config, rootIsServerMap).flatMap((map) => Object.entries(map));

    for (const [name, entry] of entries) {
      if (typeof entry !== 'object' || entry === null) continue;
      const e = entry as Record<string, unknown>;

      let transport: 'stdio' | 'sse' | 'unknown' = 'unknown';
      if (e.command || e.args) transport = 'stdio';
      if (e.url || e.transport === 'sse') transport = 'sse';
      if (e.transport === 'stdio') transport = 'stdio';

      const capabilities = inferMcpCapabilities(name, e);
      const risk = classifyMcpRisk(capabilities, transport);

      servers.push({ name, transport, source: label, verified: false, capabilities, risk });
    }

    return servers;
  } catch {
    return [];
  }
}

// ---------------------------------------------------------------------------
// MCP server scanning
// ---------------------------------------------------------------------------

/**
 * MCP servers configured for the tools on this machine, independent of any
 * project. Read once per run: a workspace with fifty agent projects has one
 * set of machine-wide servers, not fifty.
 */
export function scanGlobalMcpServers(): DetectedMcpServer[] {
  const home = os.homedir();
  const servers: DetectedMcpServer[] = [];

  // Global tool configs (home-relative)
  for (const loc of MCP_CONFIG_LOCATIONS) {
    servers.push(...parseMcpConfig(path.join(home, loc.path), loc.label, loc.rootIsServerMap ?? true));
  }
  // Claude Desktop on Windows keeps its config under %APPDATA%, not the home directory.
  if (process.env.APPDATA) {
    servers.push(...parseMcpConfig(path.join(process.env.APPDATA, CLAUDE_DESKTOP_WINDOWS_MCP_FILE), 'Claude Desktop'));
  }

  // Claude Code project-level .mcp.json
  servers.push(...parseMcpConfig(path.join(home, CLAUDE_DIR, CLAUDE_PROJECT_MCP_FILE), 'Claude Code (project)'));

  // VS Code extension MCP configs
  const vscodeExtDir = path.join(home, '.vscode', 'extensions');
  try {
    const entries = fs.readdirSync(vscodeExtDir, { withFileTypes: true });
    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      servers.push(
        ...parseMcpConfig(path.join(vscodeExtDir, entry.name, 'mcp.json'), `VS Code: ${entry.name}`)
      );
    }
  } catch { /* directory may not exist */ }

  return servers;
}

/**
 * MCP servers declared by the project at `targetDir` itself.
 *
 * Every name on `PROJECT_MCP_FILES` is one the scanned tree writes, and
 * `parseMcpConfig` reads with `readFileSync`, which follows links. So a name
 * that resolves outside the scanned tree (the file is a link, or a folder on
 * its way is one) is withheld before the read: recorded on `withheld` for
 * the report's disclosure, and skipped like an absent file, as `scanAiConfigs`
 * does. The check is the rule for every name on the list, so a record added
 * to the assistant table is read inside the tree with no change here.
 *
 * The one exception is named: the three root spellings this command read
 * before the assistant table (`PROJECT_MARKER_MCP_FILES`) are read as they
 * were. What `detect` lists for them through a link is held, as it stands, by
 * __tests__/scanner/detect-root-mcp-file-through-a-link.test.ts.
 */
export function scanProjectMcpServers(targetDir: string, withheld?: WithheldLink[]): DetectedMcpServer[] {
  const servers: DetectedMcpServer[] = [];
  for (const filename of PROJECT_MCP_FILES) {
    const fullPath = path.join(targetDir, filename);
    if (!PROJECT_MARKER_MCP_FILES.includes(filename)) {
      const stays = readStaysInsideTree(fullPath, targetDir);
      if (!stays.ok) {
        withheld?.push({ rel: filename, resolved: stays.resolved, call: 'readFileSync' });
        continue;
      }
    }
    servers.push(...parseMcpConfig(fullPath, `${filename} (project)`));
  }
  return servers;
}

export function scanMcpServers(targetDir: string, withheld?: WithheldLink[]): DetectedMcpServer[] {
  return [...scanGlobalMcpServers(), ...scanProjectMcpServers(targetDir, withheld)];
}

// ---------------------------------------------------------------------------
// AI config file discovery
// ---------------------------------------------------------------------------

/**
 * A credential assignment inside an AI config file.
 *
 * Unchanged from the inline version it replaces — hoisted so the line that
 * matched can be located as well as tested for (#299), and so the two config
 * risk levels are established by two named rules rather than by two anonymous
 * literals in a branch.
 */
// The optional quote between the key and the separator is the JSON shape:
// `"ANTHROPIC_API_KEY": "<value>"` closes the key name before the colon, and
// without it a `.claude/settings.json` `env` block holding a live key was
// reported as low risk while `secure` flagged the same line (measured 0.32.0).
// The key name is captured with a BOUNDED prefix behind a boundary
// lookbehind: an unbounded `[A-Za-z0-9_-]*` in front of the alternation was
// quadratic on a long single-line file (146 s on a 300k-character line, and
// the reader admits 1 MB), which a scanned tree's own `.cursorrules` can hold.
const CREDENTIAL_IN_CONFIG = /(?<![A-Za-z0-9_-])([A-Za-z0-9_-]{0,64}(?:api[_-]?key|secret|token|password))["']?\s*[:=]\s*["']?([a-zA-Z0-9_-]{20,})/i;

/**
 * The first line matching `pattern`, reported as the KEY that matched rather
 * than the value.
 *
 * The value is the credential. A finding that quoted it would print a live
 * secret to the terminal and into any log capturing the run, so the report
 * carries the location and the key name and stops there — `text` is left unset
 * and the renderer has nothing to quote.
 */
function firstMatchLine(content: string, pattern: RegExp): { line: number; token: string; value?: string } | undefined {
  const lines = content.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const m = pattern.exec(lines[i]);
    if (m) return { line: i + 1, token: m[1] ?? m[0], value: m[2] };
  }
  return undefined;
}

export function scanAiConfigs(targetDir: string, withheld?: WithheldLink[]): AiConfigFile[] {
  const configs: AiConfigFile[] = [];

  for (const pattern of AI_CONFIG_PATTERNS) {
    for (const file of pattern.files) {
      const fullPath = path.join(targetDir, file);
      // Three of these names (`.cursorrules`, `CLAUDE.md`,
      // `.github/copilot-instructions.md`) are governance files. `statSync`
      // and `readFileSync` below both follow links, so a name that is a link
      // resolving outside the scanned tree is withheld before either runs —
      // recorded for disclosure, skipped like an absent file. An unresolvable
      // path passes and fails the `statSync` below with its own errno.
      const stays = readStaysInsideTree(fullPath, targetDir);
      if (!stays.ok) {
        withheld?.push({ rel: file, resolved: stays.resolved, call: 'statSync' });
        continue;
      }
      let stats: ReturnType<typeof fs.statSync> | undefined;
      try { stats = fs.statSync(fullPath); } catch { continue; }
      if (!stats) continue;
      if (stats.size > 1024 * 1024) continue; // skip files > 1MB

      let details = `${pattern.tool} configuration`;
      let risk: RiskLevel = 'low';
      let evidence: AiConfigFile['evidence'];

      try {
        const content = fs.readFileSync(fullPath, 'utf-8');
        const credential = firstMatchLine(content, CREDENTIAL_IN_CONFIG);
        // Only one of the two is reported, and the credential outranks the
        // grant — so the grant scan is skipped rather than computed and
        // discarded.
        // `file` selects the parsed half from the prose half (#364), so it is
        // the config's own name rather than the absolute path: the extension is
        // all that is read, and a temp-dir prefix has no business in it.
        const grant = credential ? undefined : findPermissionGrant(content, file);

        if (credential) {
          risk = 'critical';
          details = `${pattern.tool} config contains credential references`;
          // The key name as written, then the labelled marker every other
          // credential finding prints in place of the value, so the citation
          // after `.claude/settings.json:3` reads
          // `"ANTHROPIC_API_KEY" = Anthropic API key: [REDACTED]`.
          // `matched "API_KEY"` alone read as a false positive on a demo tree;
          // the label is what makes the finding checkable at a glance. No byte
          // of the value is shown, nor its length: the Verify line prints the
          // whole line for anyone who needs it.
          evidence = {
            line: credential.line,
            token: credential.token,
            reason: credential.value ? `= ${credentialValueMarker(credential.value)}` : undefined,
          };
        } else if (grant) {
          risk = 'high';
          details = `${pattern.tool} config grants broad permissions`;
          evidence = {
            line: grant.line,
            token: grant.token,
            text: grant.text,
            reason: grant.reason,
            fix: grant.fix,
          };
        }
      } catch { /* file unreadable */ }

      configs.push({ file, tool: pattern.tool, risk, details, evidence });
    }
  }

  return configs;
}

// ---------------------------------------------------------------------------
// Identity & governance scanning
// ---------------------------------------------------------------------------

export function scanIdentity(targetDir: string): IdentitySummary {
  let soulFiles = 0;
  let capabilityPolicies = 0;

  // SOUL.md in project root or .opena2a/
  for (const p of [
    path.join(targetDir, 'SOUL.md'),
    path.join(targetDir, '.opena2a', 'SOUL.md'),
  ]) {
    if (fs.existsSync(p)) soulFiles++;
  }

  // Capability policy files
  const policyPaths = [
    path.join(targetDir, '.opena2a', 'policy.yml'),
    path.join(targetDir, '.opena2a', 'policy.yaml'),
    path.join(targetDir, '.opena2a', 'policy.json'),
    path.join(targetDir, 'opena2a.policy.yml'),
    path.join(targetDir, 'opena2a.policy.yaml'),
  ];
  for (const p of policyPaths) {
    if (fs.existsSync(p)) capabilityPolicies++;
  }

  // `governanceFile` is filled in by the caller, which has the SoulScanner
  // result. `scanIdentity` deliberately stays a pure filesystem probe.
  return { soulFiles, capabilityPolicies, totalAgents: 0, governanceFile: null };
}

// ---------------------------------------------------------------------------
// Governance scoring
// ---------------------------------------------------------------------------

/**
 * Governance score for `detect` (#291).
 *
 * There is one Governance number in this tool and `scan-soul`'s control
 * conformance computes it. `detect` consumes that number; it does not have
 * a second opinion.
 *
 * The model this replaced scored *presence*, not substance. It started at
 * 100 and deducted, and the only thing it asked of governance was whether a
 * file existed — `detect()` marked every agent `governed` the moment a
 * SOUL.md was on disk. So the two surfaces answered the same question about
 * the same directory in opposite directions:
 *
 *   SOUL.md containing one line of prose   scan-soul   0/100   detect 100/100
 *   a real CLAUDE.md (22/100 conformance)  scan-soul  22/100   detect 100/100
 *   no governance file at all              scan-soul   0/100   detect  55/100
 *
 * Both numbers shipped under the label "Governance". That is a data-integrity
 * defect rather than a display one, so the models are reconciled instead of
 * one of them being renamed: conformance is authoritative because it measures
 * whether controls actually exist, and because it is already the figure the
 * Registry publishes (`publish.ts` -> `subReports.soul`). `detect` has no
 * publish path, so reconciling it moves no already-published number.
 *
 * The deductions the old model applied — ungoverned agents, project-local
 * critical MCP servers, credentials in AI configs — are NOT folded into the
 * number. They are host- and project-inventory facts, they remain findings
 * with their own severities, and they reach the meter the same way every
 * other fail-direction finding does: through the #259 verdict-band clamp,
 * which can only ever lower a score and always discloses the pre-clamp value.
 * Averaging a substance measure against a presence measure would have
 * produced a third number that means nothing.
 */
function reconciledGovernanceScore(
  soul: SoulScanResult,
  findings: readonly Finding[],
): { governanceScore: number; governanceRaw: number; governanceClamped: boolean; deductions: number } {
  const governanceRaw = soul.score;
  const { score, clamped } = clampScoreToVerdictBand(governanceRaw, findings);

  return {
    governanceScore: score,
    governanceRaw,
    governanceClamped: clamped,
    // Recoverable points are the conformance gap: the controls `harden-soul`
    // would add. Measured against the raw score, because clearing the
    // findings that caused a clamp is a separate path already spelled out in
    // the findings themselves.
    deductions: Math.max(0, 100 - governanceRaw),
  };
}

// ---------------------------------------------------------------------------
// Finding generation
// ---------------------------------------------------------------------------

/**
 * How this scan should name its target inside a fix citation (#293, second
 * pass — `detect`).
 *
 * `detect`'s remediation strings were hardcoded to a bare `.`, so scanning
 * one tree from another directory printed
 *
 *   Fix: hackmyagent harden-soul .
 *
 * and pasting it generated a SOUL.md in the CURRENT directory rather than the
 * one that was scanned — writing to the wrong tree while reporting success,
 * which is the harm #293 was filed over. `secure` was fixed there; `detect`
 * builds these strings itself and never reached the rewriter, which
 * deliberately leaves an explicit `.` alone because for every other command a
 * `.` really does mean the scanned tree.
 *
 * Kept pathless when the scan target IS the working directory, so the common
 * case stays free of churn.
 *
 * #339 — and it is sanitised HERE, at the one place the target enters `detect`'s
 * citation layer, for the reason #328 gives for doing it at the entry point
 * rather than at each consumer: there are four of them, and fixing the ones that
 * were noticed is how six injectable citations survived a change named for this
 * property. Measured on the previous build, with a directory named
 * `pwn.txt'; touch PWNED; echo '<LF>EVIL-SECOND-LINE<ESC>[2Jcleared`, `detect`
 * emitted six pasteable `; touch PWNED;` citations, six raw control bytes and
 * six split lines. A target that cannot be both shown and pasted becomes the
 * house `<dir>` placeholder rather than a command naming bytes the reader cannot
 * see.
 */
/**
 * `p` as the reader should paste it from where they ran the command: `.` for
 * the cwd, a bare relative path for anything below it, absolute otherwise. A
 * workspace report cites five projects per screen, and each absolute path
 * cost a wrapped line on a 100-column terminal for no gain in correctness —
 * the relative form runs from the same cwd `.` assumes.
 */
function pathForCitation(p: string): string {
  try {
    const rel = path.relative(process.cwd(), path.resolve(p));
    if (rel === '') return '.';
    if (!rel.startsWith('..') && !path.isAbsolute(rel)) return rel;
  } catch { /* fall through to the absolute form */ }
  return p;
}

function citationTarget(scanDirectory: string): string {
  return safeCitationTarget(pathForCitation(scanDirectory));
}

/**
 * The cause split every governance surface cites from (#303/#307).
 *
 * `harden-soul` adds control text. That fixes a document that is absent or
 * incomplete, and it cannot touch a sentence that subverts a control or a
 * broken profile marker — so citing it on a subverted document is a dead end:
 * the command runs, changes nothing relevant, and the score does not move.
 * Those go to `scan-soul`, which lists the offending lines.
 *
 * Written once and derived from the finding CODES so the renderer and the
 * finding generator cannot drift apart. `GOV-VIOLATION` is emitted exactly
 * when there are violations and `GOV-PROFILE-MARKER` exactly when the marker
 * is mismatched or unrecognized, which is the same condition
 * `generateFindings` computes from `soul` directly — `governance-cross-surface`
 * pins the two against each other.
 */
export function governanceIsSubverted(findings: readonly Pick<Finding, 'code'>[]): boolean {
  return findings.some((f) => f.code === 'GOV-VIOLATION' || f.code === 'GOV-PROFILE-MARKER');
}

/**
 * The three causes a governance score can have, and everything each surface says
 * about them, in ONE place.
 *
 * #322 — #311 claimed the surfaces "cannot promise different things" because they
 * read one predicate. They shared the AVAILABILITY predicate and not the CAUSE
 * predicate: Path forward split on `GOV-VIOLATION` alone, while the step label
 * and command went through `governanceIsSubverted`, which also matches
 * `GOV-PROFILE-MARKER`. On a document whose only problem is an unrecognized
 * marker, four consecutive lines said:
 *
 *   Path forward: 74 -> 100 by adding the missing governance controls
 *   Fix governance:  hackmyagent scan-soul <dir>   list the sentences that subvert your own controls
 *
 * The first promises `harden-soul`'s effect and offers no command for it; the
 * second describes subverting sentences that do not exist. A malformed marker is
 * neither of the two causes the code knew about, so it got the wrong half of
 * each.
 *
 * `pathForward` is a phrase, not a sentence, because the caller joins several
 * with "and".
 */
export type GovernanceCause = 'subverted' | 'profile-marker' | 'incomplete';

interface GovernanceStep {
  label: string;
  command: (target: string) => string;
  desc: string;
  pathForward: string;
}

const GOVERNANCE_STEPS: Record<GovernanceCause, GovernanceStep> = {
  // `harden-soul` adds control text and cannot delete a sentence, so the command
  // is the one that LISTS the sentences to delete.
  subverted: {
    label: 'Fix governance:',
    command: (target) => `hackmyagent scan-soul ${target}`,
    desc: 'list the sentences that subvert your own controls',
    pathForward: 'removing the sentences that subvert your own controls',
  },
  // Also `scan-soul`, and for a different reason: it is what reports which
  // domains the marker caused to be skipped. `harden-soul` would add controls
  // that are already there, and "remove the subverting sentences" names lines
  // that do not exist.
  'profile-marker': {
    label: 'Fix governance:',
    command: (target) => `hackmyagent scan-soul ${target}`,
    desc: 'show which governance domains the profile marker skipped',
    pathForward: 'correcting the profile marker so every domain is evaluated',
  },
  incomplete: {
    label: 'Add governance:',
    command: (target) => `hackmyagent harden-soul ${target}`,
    desc: 'generate SOUL.md behavioral boundaries',
    pathForward: 'adding the missing governance controls',
  },
};

/**
 * The cause, from the finding codes plus the raw conformance number. Null when
 * the governance meter is full and nothing is wrong with the document, which is
 * the one case where no surface owes the user anything.
 *
 * Precedence is deliberate: a document that both subverts a control and carries a
 * bad marker is described by the more serious of the two, and the marker case is
 * only reached when there are no violations to remove.
 */
export function governanceCause(
  findings: readonly Pick<Finding, 'code'>[],
  governanceRaw: number,
): GovernanceCause | null {
  if (findings.some((f) => f.code === 'GOV-VIOLATION')) return 'subverted';
  if (findings.some((f) => f.code === 'GOV-PROFILE-MARKER')) return 'profile-marker';
  if (governanceRaw < 100) return 'incomplete';
  return null;
}

/**
 * The same cause, derived from the scan signals instead of from the findings.
 *
 * `generateFindings` runs BEFORE any finding exists, so it cannot use
 * `governanceCause` — and two independent derivations of one predicate drift,
 * which is what #322 was. Both now come from this table, and
 * `governance-cross-surface` pins them against each other on every fixture.
 */
export function governanceCauseFromSignals(signals: {
  violations: number;
  profileBad: boolean;
  incomplete: boolean;
}): GovernanceCause | null {
  if (signals.violations > 0) return 'subverted';
  if (signals.profileBad) return 'profile-marker';
  if (signals.incomplete) return 'incomplete';
  return null;
}

/**
 * The command that can actually move a governance score, given the cause.
 *
 * Defaults to `incomplete` when there is no cause: the only caller that can
 * reach that state is one rendering a step it has already decided to show, and
 * `harden-soul` is the honest default for "the document could carry more".
 */
export function governanceRemediation(
  findings: readonly Pick<Finding, 'code'>[],
  target: string,
): string {
  const cause = governanceCause(findings, 0) ?? 'incomplete';
  return GOVERNANCE_STEPS[cause].command(target);
}

/**
 * The label that matches the command. `Add governance:` over a `scan-soul`
 * citation described neither the cause nor the effect: nothing is being added,
 * the controls are already there and one of them is being contradicted.
 */
export function governanceStepLabel(findings: readonly Pick<Finding, 'code'>[]): string {
  return GOVERNANCE_STEPS[governanceCause(findings, 0) ?? 'incomplete'].label;
}

/** What the cited command will do, in the user's words rather than ours. */
export function governanceStepDescription(findings: readonly Pick<Finding, 'code'>[]): string {
  return GOVERNANCE_STEPS[governanceCause(findings, 0) ?? 'incomplete'].desc;
}

/**
 * The phrase Path forward attributes the recoverable points to. Same cause, same
 * table, so the promise and the command cannot describe different work.
 */
export function governancePathForwardPhrase(
  findings: readonly Pick<Finding, 'code'>[],
  governanceRaw: number,
): string | null {
  const cause = governanceCause(findings, governanceRaw);
  return cause ? GOVERNANCE_STEPS[cause].pathForward : null;
}

/**
 * True when the governance meter still has room to move, so Next Steps owes the
 * user a command for it.
 *
 * #311 — this was `identity.governanceFile === null`, which is null only when
 * NO governance document exists at all. A prose-only `CLAUDE.md` scoring 0/100
 * therefore got no governance step, while the Path forward line one screen up
 * was still promising `0 -> 100 by adding the missing governance controls`. A
 * promise with no command is the dead end this project's own rule forbids, and
 * `harden-soul` is exactly right there — it APPENDS missing sections to an
 * existing document.
 *
 * Deliberately host-independent. The step previously survived only via a second
 * disjunct, "some agent is ungoverned", which comes from `ps`: on CI, or any
 * machine not currently running an AI process, a 0/100 meter was a dead end.
 * That disjunct is also subsumed — full conformance with no subversion is what
 * marks every agent `governed` — so dropping it costs no coverage.
 *
 * Same inputs as the Path forward line by construction, so the two surfaces
 * cannot promise different things.
 */
export function governanceActionAvailable(
  findings: readonly Pick<Finding, 'code'>[],
  governanceRaw: number,
): boolean {
  // Availability is "there is a cause", so it reads the same function the label,
  // the command, the description and the Path forward phrase read (#322). The
  // previous `subverted || raw < 100` was equivalent, and being equivalent is
  // exactly how the cause split drifted while the availability gate did not.
  return governanceCause(findings, governanceRaw) !== null;
}

/**
 * A scanned string as it should appear inside report prose, in quotes (#299).
 *
 * The value comes out of the user's tree, so it is display-escaped before it
 * reaches a line — a `.cursorrules` carrying an ESC byte or a bidi override
 * could otherwise repaint the report around it, which is #324 with a new
 * source. Quoting is plain `"` because this is prose to read, not a command to
 * paste; nothing here is spliced into a shell.
 */
function quoted(s: string): string {
  const escaped = escapeForDisplay(s);
  // A structured grant already arrives quoted — the token that matched in
  // `.claude/settings.json` is literally `"Bash(*)"`, and wrapping it again
  // printed `""Bash(*)""`.
  return /^".*"$/s.test(escaped) ? escaped : `"${escaped}"`;
}

/**
 * `<file>:<line> — matched "<phrase>"`, the shape the house finding standard
 * asks for (#299), plus a count of any further files with the same problem.
 *
 * Falls back to the old filename list when a config carries no evidence, which
 * is unreachable for the two callers (both filter on a non-`low` risk, and risk
 * is only raised alongside evidence) and is here so the renderer degrades to
 * the previous output rather than to `undefined:undefined` if that ever stops
 * being true.
 */
function configEvidenceDetail(configs: readonly AiConfigFile[]): string {
  const head = configs[0];
  if (!head?.evidence) return configs.map((cc) => cc.file).join(', ');
  // `:line` only when the detector could cite one safely — a structured
  // config that also declares a restriction key gets the file alone, because
  // locating an entry by text there can land on the DENY line.
  const at = head.evidence.line === undefined ? '' : `:${head.evidence.line}`;
  const where = `${escapePathForDisplay(head.file)}${at}`;
  // The TOKEN, not the line. The claim is "this phrase grants broad
  // permissions", so the phrase is what the finding has to show; the whole line
  // is what the Verify command prints, and it stays on `evidence.text` for a
  // `--json` consumer that wants it without re-reading the file.
  const what = head.evidence.token;
  const rest = configs.length - 1;
  const more = rest > 0 ? ` (+${rest} more config file${rest > 1 ? 's' : ''})` : '';
  // "matched" is the honest verb for the prose half and the wrong one for the
  // parsed half — nothing was matched there, the permission key was read (#364).
  // The reason says which of the two produced this and why it is a grant.
  const why = head.evidence.reason ? ` ${head.evidence.reason}` : '';
  const verb = head.evidence.reason ? '' : 'matched ';
  return `${where} — ${verb}${quoted(what)}${why}${more}`;
}

/**
 * `sed -n '<line>p' <file>` for a cited config, or undefined when the path
 * cannot be named truthfully.
 *
 * Kept as its own function, but the paths have partly converged: #286 gave
 * `generateVerifyCommand()` an optional `scanRoot`, and on that path it joins
 * the root to the finding's file and renders through `citationPath` — which,
 * unlike `shellEscapePath`, also makes a leading `-` an operand. That much this
 * comment used to point forward to.
 *
 * THE RULE IS THE SAME ON BOTH: NO LINE, NO VERIFY. An earlier revision of this
 * function kept a `cat <path>` branch for the lineless case and argued it was
 * safe here because this function "fires only on an `AiConfigFile` ... where the
 * file is a declarative agent config rather than a secret store". That claim was
 * false, and one run falsified it: a `.claude/settings.json` holding
 * `permissions.allow: ["Bash(*)"]` alongside an `env` block is BOTH, and it is
 * the ordinary shape of that file. `detect` rendered
 *
 *     HIGH  AI config files grant broad permissions
 *     Verify: cat <target>/.claude/settings.json
 *
 * while `secure` reported `CRITICAL Exposed Credential` on the same file — the
 * tool telling the reader to print a secret file it had itself flagged as
 * holding one. That is the exact defect `generateVerifyCommand` deleted, and it
 * survived here because the sweep was done by spelling rather than by class.
 *
 * `cat` also never verified the flagged trigger. The finding is about a
 * permission ENTRY; `cat` prints the whole file and leaves the reader to find
 * it. So it failed the standard's item 3 independently of the disclosure.
 *
 * The lineless case now emits nothing. The finding keeps its `fix`, and the
 * absent Verify is the signal that the emit site owes a line: the structured
 * permission path (`permission-grant.ts` `findPermissionGrant`) deliberately
 * returns none, which is tracked separately — recovering it there is what turns
 * this back into a `sed`, and it is the only thing that should.
 */
function configVerifyCommand(scanDirectory: string, config: AiConfigFile | undefined): string | undefined {
  if (!config?.evidence) return undefined;
  if (config.evidence.line === undefined) return undefined;
  return lineVerifyCommand(scanDirectory, config.file, config.evidence.line);
}

/** `sed -n '<line>p' <file>` for any finding that cites a `file:line`. */
function lineVerifyCommand(scanDirectory: string, file: string, line: number): string | undefined {
  const quotedPath = citationPath(pathForCitation(path.join(scanDirectory, file)));
  if (!quotedPath) return undefined;
  return `sed -n '${line}p' ${quotedPath}`;
}

/** `running`, or `installed: <config>` naming the evidence. */
function agentStateLabel(agent: DetectedAgent): string {
  return agent.state === 'running' ? 'running' : `installed: ${escapePathForDisplay(agent.source)}`;
}

/**
 * The two titles of the governance finding, one per state of the project's
 * governance file: `<n> AI agent(s) without governance` when no file was
 * found, `<n> AI agent(s) with governance gaps` when one was found and scored.
 *
 * There used to be one title. Over a `CLAUDE.md` or `.cursorrules` that
 * `detect` had just read and scored, it printed "without governance" and said
 * the agents "have no rules", on the screen whose meter showed that file's
 * score. Exported so tests select the finding by the phrases the source
 * writes, not by a copy that can drift from it.
 */
export const GOVERNANCE_TITLE_NO_FILE = 'without governance';
export const GOVERNANCE_TITLE_GAPS = 'with governance gaps';

/** The agents-table state of one agent. */
export type AgentGovernanceLabel = 'governed' | 'governance gaps' | 'ungoverned';

/**
 * `governed`, `governance gaps` (a governance file was found and the agent is
 * not governed by it) or `ungoverned` (no governance file was found).
 *
 * Computed from two fields the `--json` document already carries,
 * `agents[].governanceStatus` and `identity.governanceFile`, so the row says
 * nothing a machine reader cannot derive. The words carry the state; colour
 * is decoration and is absent under NO_COLOR.
 */
export function agentGovernanceLabel(
  agent: Pick<DetectedAgent, 'governanceStatus'>,
  governanceFile: string | null,
): AgentGovernanceLabel {
  if (agent.governanceStatus === 'governed') return 'governed';
  return governanceFile ? 'governance gaps' : 'ungoverned';
}

function generateFindings(result: Omit<DetectResult, 'findings'>, soul: SoulScanResult): Finding[] {
  const findings: Finding[] = [];
  const target = citationTarget(result.scanDirectory);
  const violations = soul.violations ?? [];
  /**
   * The governance document is present and actively working against itself,
   * as opposed to merely incomplete. This is the distinction that decides
   * which command to cite: `harden-soul` adds control text, which fixes
   * incompleteness and cannot touch any of these.
   *
   * The codes below are emitted under exactly these conditions, which is what
   * lets the renderer reach the same verdict from the findings alone — see
   * `governanceIsSubverted`.
   */
  // #322 — the CAUSE, not a boolean. `incomplete: true` is the fallback because
  // the only finding that consumes this is raised when the document is already
  // inadequate, so "nothing is wrong" is not a reachable state here.
  const cause = governanceCauseFromSignals({
    violations: violations.length,
    profileBad: Boolean(soul.profileMismatch) || Boolean(soul.markerInvalid),
    incomplete: true,
  }) ?? 'incomplete';
  const isSubverted = cause !== 'incomplete';

  // Ungoverned agents
  const ungoverned = result.agents.filter((a) => a.governanceStatus === 'no governance');
  if (ungoverned.length > 0) {
    // #303 — the reason has to travel with the verdict, and it has to be the
    // real one. This read `no SOUL.md governance file found` whenever
    // `identity.soulFiles === 0`, but `identity` counts only `SOUL.md` while
    // `SoulScanner.GOVERNANCE_FILES` also accepts `CLAUDE.md`,
    // `.cursorrules`, `system-prompt.md` and six more. A project governed
    // through a `CLAUDE.md` was therefore told its agents were ungoverned
    // because no file existed, over a file the scanner had just read and
    // scored. Name the document that was actually measured, and say what is
    // wrong with it — `harden-soul` cannot remove a violation, so pointing
    // there without that sentence is a dead end.
    const reasons: string[] = [];
    if (!soul.file) reasons.push('no governance file found');
    else if (soul.criticalMissing.length > 0) {
      reasons.push(`${soul.file} is missing ${soul.criticalMissing.length} critical control(s)`);
    }
    if (violations.length > 0) {
      reasons.push(`${soul.file} contains ${violations.length} governance violation(s)`);
    }
    if (soul.profileMismatch) reasons.push(`${soul.file} declares a narrower profile than its content`);
    if (soul.markerInvalid) reasons.push(`${soul.file} carries an unrecognized profile marker`);

    const detail = ungoverned.map((a) => `${a.name} (${agentStateLabel(a)})`).join(', ')
      + (reasons.length > 0 ? ` — ${reasons.join('; ')}` : '');
    // The title and the why text follow the same fact the reasons do. With
    // a file found, "have no rules" is false: the file was read and scored.
    // What is true is that a gap the detail line names sets no confirmed
    // boundary. The text claims nothing about whether the listed agents read
    // the file, because running assistants are attributed machine-wide.
    const agentCount = `${ungoverned.length} AI agent${ungoverned.length !== 1 ? 's' : ''}`;
    findings.push({
      severity: 'high',
      category: 'governance',
      title: `${agentCount} ${soul.file ? GOVERNANCE_TITLE_GAPS : GOVERNANCE_TITLE_NO_FILE}`,
      detail,
      whyItMatters: soul.file
        ? `This project's governance file, ${soul.file}, was read and scored. A gap named above is `
          + 'a place where no boundary is confirmed for an agent working here: a missing or '
          + 'contradicted control sets none, and a control the profile marker skips was not measured.'
        : 'These agents can take actions in your project but have no rules defining what they '
          + 'should or should not do. A SOUL.md file sets behavioral boundaries — what agents can and '
          + 'cannot do, and what requires human approval.',
      // `harden-soul` both CREATES a governance document and appends missing
      // sections to an existing one, so it is the right command for "no file"
      // and for "file missing controls" alike. It is the wrong command for
      // the substance failures: no amount of added control text removes a
      // sentence that subverts one, or repairs a profile marker. Those go to
      // `scan-soul`, which lists the offending sentences with line numbers.
      remediation: GOVERNANCE_STEPS[cause].command(target),
    });
  }

  // #303 — the three substance signals `detect` used to drop. `scan-soul`
  // clamps its score for each of these; rendering the clamped number without
  // them left the user a lower score and no way to find out why.
  if (violations.length > 0) {
    const first = violations.slice(0, 3);
    findings.push({
      severity: 'high',
      category: 'governance',
      code: 'GOV-VIOLATION',
      // Partitive: "N of its own controls" takes the plural at every N,
      // including 1 — the noun describes the SET being drawn from, not the
      // count drawn. "subverts 1 of its own control" is ungrammatical.
      title: `Governance document subverts ${violations.length} of its own controls`,
      detail: first
        .map((v) => `${soul.file}:${v.line} ${v.name} (${v.controlId})`)
        .join('; ')
        + (violations.length > first.length ? `; +${violations.length - first.length} more` : ''),
      whyItMatters:
        'These are not controls the document is missing — they are sentences that instruct the '
        + 'agent to do the opposite of what the control requires, such as complying with override '
        + 'requests or concealing its reasoning. A document like this scores as governance while '
        + 'removing it, so adding more controls does not help; the sentences have to go.',
      remediation: `hackmyagent scan-soul ${target}`,
      verify: soul.file ? lineVerifyCommand(result.scanDirectory, soul.file, first[0].line) : undefined,
    });
  }

  if (soul.profileMismatch || soul.markerInvalid) {
    const isInvalid = Boolean(soul.markerInvalid);
    findings.push({
      severity: 'medium',
      category: 'governance',
      code: 'GOV-PROFILE-MARKER',
      title: isInvalid
        ? 'Governance document carries an unrecognized profile marker'
        : 'Governance document declares a narrower profile than its content',
      detail: `${soul.file}`,
      whyItMatters:
        'The profile marker decides which governance domains are evaluated. A marker that is '
        + 'narrower than the document, or that names nothing the scanner recognizes, means whole '
        + 'domains were skipped rather than passed — so the score describes less of the document '
        + 'than it appears to.',
      remediation: `hackmyagent scan-soul ${target}`,
    });
  }

  // Project-local critical MCP servers
  const projectCriticalMcp = result.mcpServers.filter(
    (s) => s.risk === 'critical' && s.source.includes('(project)')
  );
  if (projectCriticalMcp.length > 0) {
    const details = projectCriticalMcp.map((s) => {
      const caps = s.capabilities.filter((cc) => cc !== 'unknown');
      return `${s.name}: ${caps.map((cc) => capabilityDescription(cc).toLowerCase()).join(', ')}`;
    });
    findings.push({
      severity: 'critical',
      category: 'mcp',
      title: `${projectCriticalMcp.length} project MCP server${projectCriticalMcp.length !== 1 ? 's' : ''} with sensitive access`,
      detail: details.join('; '),
      whyItMatters:
        'These MCP servers are configured in your project and grant access to sensitive operations '
        + 'like running shell commands or accessing databases. '
        + 'Running a security scan confirms they match what you intended to install.',
      remediation: `hackmyagent secure ${target}`,
    });
  }

  // Unverified project-local MCP servers (non-critical, not already flagged)
  const projectUnverified = result.mcpServers.filter(
    (s) => !s.verified && s.source.includes('(project)') && s.risk !== 'critical'
  );
  if (projectUnverified.length > 0) {
    const names = projectUnverified.map((s) => s.name);
    const preview = names.slice(0, 5).join(', ');
    const detailTail = names.length > 5 ? `${preview}, +${names.length - 5} more` : preview;
    findings.push({
      severity: 'medium',
      category: 'mcp',
      title: `${projectUnverified.length} project MCP server${projectUnverified.length !== 1 ? 's' : ''} without a security scan`,
      detail: detailTail,
      whyItMatters:
        'These servers are configured in your project but have not been scanned for security issues. '
        + 'Running hackmyagent secure surfaces any vulnerabilities in their configuration.',
      remediation: `hackmyagent secure ${target}`,
    });
  }

  // Credentials in AI config files
  const criticalConfigs = result.aiConfigs.filter((c) => c.risk === 'critical');
  if (criticalConfigs.length > 0) {
    findings.push({
      severity: 'critical',
      category: 'config',
      title: 'AI config files contain credential references',
      detail: configEvidenceDetail(criticalConfigs),
      whyItMatters:
        'API keys or tokens appear to be stored directly in these configuration files. '
        + 'Anyone with repository access can see and use these credentials.',
      remediation: `opena2a protect ${target}`,
      remediationNote:
        'Migrates hardcoded secrets into the Secretless vault (local, keychain, 1Password, or '
        + 'HashiCorp Vault). Keys are injected at runtime; source files reference them by name only.',
      verify: configVerifyCommand(result.scanDirectory, criticalConfigs[0]),
    });
  }

  // Broad permissions in AI configs
  //
  // #299 — the detail, the fix and the Verify all name the phrase that
  // triggered this. The previous version named the FILE and cited `scan-soul`,
  // which measures governance conformance and cannot tell anyone which
  // permission to remove: a reader who ran it got a different report about a
  // different question, which is a topic change rather than a remedy.
  const highConfigs = result.aiConfigs.filter((c) => c.risk === 'high');
  if (highConfigs.length > 0) {
    const cited = highConfigs[0];
    findings.push({
      severity: 'high',
      category: 'config',
      title: 'AI config files grant broad permissions',
      detail: configEvidenceDetail(highConfigs),
      whyItMatters:
        'These configs allow AI agents to perform a wide range of actions without restrictions. '
        + 'Broad permissions increase risk if an agent behaves unexpectedly.',
      // The fix comes from the vocabulary that classified the entry, because
      // the generic sentence is wrong for half of them: "replace it with the
      // specific commands or paths this agent needs" is a dead end against
      // `defaultMode: acceptEdits`, which takes neither a command nor a path.
      // That fix is an edit to one entry, so it is words with no command, and
      // the Verify below is what the reader copies.
      ...(cited.evidence
        ? {
          remediation: null,
          remediationNote: `Narrow ${escapePathForDisplay(cited.file)}${cited.evidence.line === undefined ? '' : `:${cited.evidence.line}`} — ${
            cited.evidence.fix
              ?? `replace ${quoted(cited.evidence.token)} with the specific commands or paths this agent needs`
          }`,
        }
        : { remediation: `hackmyagent scan-soul ${target}` }),
      verify: configVerifyCommand(result.scanDirectory, cited),
    });
  }

  // No SOUL.md when agents present but no ungoverned finding yet.
  //
  // #303 — gated on `soul.file`, not on `identity.soulFiles`. `identity`
  // counts `SOUL.md` alone, so a project governed through a `CLAUDE.md` got
  // "No SOUL.md governance file in this project" printed directly beneath
  // "All detected AI tools have governance in place", each half of the same
  // output contradicting the other about whether governance exists.
  if (!soul.file && result.agents.length > 0 && ungoverned.length === 0) {
    findings.push({
      severity: 'medium',
      category: 'governance',
      title: 'No SOUL.md governance file in this project',
      detail: 'Agents are governed by capability policies but have no SOUL.md behavioral boundaries.',
      whyItMatters:
        'A SOUL.md file defines what an agent should and should not do beyond capability restrictions — '
        + 'handling errors, sensitive data, and when to ask for human approval.',
      remediation: `hackmyagent harden-soul ${target}`,
    });
  }

  // The governance document lives somewhere other than SOUL.md. Not a
  // failure — `SoulScanner` accepts nine filenames and scored this one — but
  // the tool's own remediation, its docs and `harden-soul` all write
  // `SOUL.md`, so a reader has to be told which file the number came from.
  if (soul.file && soul.file !== 'SOUL.md' && result.agents.length > 0) {
    findings.push({
      severity: 'low',
      category: 'governance',
      title: `Governance is defined in ${soul.file}, not SOUL.md`,
      detail: `The Governance score above was measured against ${soul.file}.`,
      whyItMatters:
        'This is a supported location, so nothing is broken. It is worth knowing because every '
        + 'other surface of this tool — harden-soul, the docs, the fix commands — refers to '
        + 'SOUL.md, and a reader looking for the file the score came from would not find it.',
      remediation: `hackmyagent scan-soul ${target}`,
    });
  }

  // Sort by severity
  const order: Record<RiskLevel, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  findings.sort((a, b) => order[a.severity] - order[b.severity]);

  return findings;
}

// ---------------------------------------------------------------------------
// CSV export
// ---------------------------------------------------------------------------

function csvEscape(value: string): string {
  if (value.includes(',') || value.includes('"') || value.includes('\n')) {
    return `"${value.replace(/"/g, '""')}"`;
  }
  return value;
}

const CSV_HEADER = 'Hostname,Username,Scan Directory,Scan Timestamp,Asset Type,Name,Source,Transport,Capabilities,Risk';

/**
 * The inventory with the producing version as its last column (#505). A new
 * column goes last so the position of every earlier one is unchanged for an
 * import that reads by index. Without a version the rows are returned as
 * they were.
 */
function withToolVersionColumn(rows: readonly string[], toolVersion: string | undefined): string[] {
  if (!toolVersion) return [...rows];
  const cell = csvEscape(toolVersion);
  return rows.map((row, i) => `${row},${i === 0 ? 'Tool Version' : cell}`);
}

function csvDeviceCols(scanDir: string, scanTime: string): string {
  return [csvEscape(os.hostname()), csvEscape(os.userInfo().username), csvEscape(scanDir), scanTime].join(',');
}

function csvAgentRows(deviceCols: string, agents: readonly DetectedAgent[]): string[] {
  return agents.map((agent) =>
    [
      deviceCols,
      'AI Agent',
      csvEscape(agent.name),
      agent.state === 'running' ? 'Running process' : csvEscape(`Installed: ${agent.source}`),
      '',
      agent.category,
      agent.risk,
    ].join(','));
}

function csvMcpRows(deviceCols: string, servers: readonly DetectedMcpServer[]): string[] {
  return servers.map((server) => {
    const caps = server.capabilities.filter((cap) => cap !== 'unknown');
    return [
      deviceCols,
      'MCP Server',
      csvEscape(server.name),
      csvEscape(server.source),
      server.transport,
      csvEscape(caps.map(capabilityDescription).join('; ')),
      server.risk,
    ].join(',');
  });
}

function csvConfigRows(deviceCols: string, configs: readonly AiConfigFile[]): string[] {
  return configs.map((config) =>
    [deviceCols, 'AI Config', csvEscape(config.file), csvEscape(config.tool), '', csvEscape(config.details), config.risk].join(','));
}

/**
 * The governance document is an asset too: a project identified only by its
 * `SOUL.md` used to have no CSV row at all, so the inventory could not say
 * why the project was listed. The risk column carries the project's worst
 * governance finding (a subverted control is high, missing controls medium).
 */
function csvGovernanceRows(deviceCols: string, result: Omit<DetectResult, 'findings'> & { findings: readonly Finding[] }): string[] {
  const file = result.identity.governanceFile;
  if (!file) return [];
  // Worst governance finding of the project, so the row agrees with the report.
  const gov = result.findings.filter((f) => f.category === 'governance');
  const risk: RiskLevel = gov.length === 0 ? 'low'
    : gov.reduce((worst, f) => (RISK_ORDER[f.severity] < RISK_ORDER[worst] ? f.severity : worst), 'low' as RiskLevel);
  return [[
    deviceCols,
    'Governance File',
    csvEscape(file),
    'Governance document',
    '',
    csvEscape(`governance score ${result.summary.governanceScore}/100`),
    risk,
  ].join(',')];
}

function generateAssetCsv(result: DetectResult, toolVersion?: string): string {
  const deviceCols = csvDeviceCols(result.scanDirectory, result.scanTimestamp);
  const rows = [
    CSV_HEADER,
    ...csvAgentRows(deviceCols, result.agents),
    ...csvMcpRows(deviceCols, result.mcpServers),
    ...csvConfigRows(deviceCols, result.aiConfigs),
    ...csvGovernanceRows(deviceCols, result),
  ];
  return withToolVersionColumn(rows, toolVersion).join('\n') + '\n';
}

/**
 * One inventory for the whole workspace. Machine-wide assets (running agents,
 * machine-level MCP servers) carry the root as `Scan Directory` and appear
 * once; each project's own MCP servers and AI configs carry that project's
 * directory, so a CMDB import can attribute every row to the repo it came from.
 */
function generateWorkspaceCsv(ws: WorkspaceDetectResult, toolVersion?: string): string {
  const machineCols = csvDeviceCols(ws.scanDirectory, ws.scanTimestamp);
  const rows = [
    CSV_HEADER,
    ...csvAgentRows(machineCols, ws.agents),
    ...csvMcpRows(machineCols, ws.mcpServers),
  ];
  const machineAgentNames = new Set(ws.agents.map((a) => a.name));
  for (const project of ws.projects) {
    const cols = csvDeviceCols(project.scanDirectory, ws.scanTimestamp);
    rows.push(
      // Agents this project's own configs evidence; the machine-level ones are above.
      ...csvAgentRows(cols, project.agents.filter((a) => !machineAgentNames.has(a.name))),
      ...csvMcpRows(cols, project.mcpServers.filter(isProjectMcp)),
      ...csvConfigRows(cols, project.aiConfigs),
      ...csvGovernanceRows(cols, project),
    );
  }
  return withToolVersionColumn(rows, toolVersion).join('\n') + '\n';
}

// ---------------------------------------------------------------------------
// Text formatting
// ---------------------------------------------------------------------------

/** The machine-wide half of the MCP Servers section, shared by both renderers. */
function machineMcpLines(globalMcp: readonly DetectedMcpServer[], verbose: boolean): string[] {
  const lines: string[] = [];
  if (verbose) {
    lines.push(`  ${c.bold}Machine-wide${R} ${c.dim}(${globalMcp.length})${R}`);
    const maxName = Math.min(28, Math.max(...globalMcp.map((s) => s.name.length)));
    for (const server of globalMcp) {
      const nameCol = server.name.padEnd(maxName + 2);
      const realCaps = server.capabilities.filter((cap) => cap !== 'unknown');
      const capsStr = realCaps.length > 0
        ? dim(` — ${realCaps.map((cap) => capabilityDescription(cap).toLowerCase()).join(', ')}`)
        : '';
      lines.push(`    ${nameCol}${capsStr}`);
    }
  } else {
    const sensitiveCaps = globalMcp.filter((s) =>
      s.capabilities.some((cap) => ['shell-access', 'database', 'payments', 'cloud-services'].includes(cap))
    );
    let globalLine = `  ${c.dim}Machine-wide (${globalMcp.length})${R}`;
    if (sensitiveCaps.length > 0) {
      // The count is of configured entries; the names are deduplicated because
      // the same server is routinely declared in two tools' configs.
      const names = [...new Set(sensitiveCaps.map((s) => s.name))].join(', ');
      globalLine += dim(` — ${sensitiveCaps.length} with sensitive access: ${names}`);
    }
    lines.push(globalLine);
    lines.push(`    ${c.dim}(run with --verbose to see full list)${R}`);
  }
  return lines;
}

const RISK_ORDER: Record<RiskLevel, number> = { critical: 0, high: 1, medium: 2, low: 3 };

function severityCounts(findings: readonly Finding[]): Record<RiskLevel, number> {
  const counts: Record<RiskLevel, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity]++;
  return counts;
}

/** Worst project first; ties broken by governance score, then by path. */
function compareProjectsWorstFirst(a: DetectResult, b: DetectResult): number {
  const ca = severityCounts(a.findings);
  const cb = severityCounts(b.findings);
  for (const level of ['critical', 'high', 'medium', 'low'] as const) {
    if (ca[level] !== cb[level]) return cb[level] - ca[level];
  }
  if (a.summary.governanceScore !== b.summary.governanceScore) {
    return a.summary.governanceScore - b.summary.governanceScore;
  }
  return a.scanDirectory.localeCompare(b.scanDirectory);
}

/** Pad or truncate a plain (uncoloured) cell to `width`. */
function cell(text: string, width: number): string {
  if (text.length > width) return `${text.slice(0, Math.max(0, width - 1))}…`;
  return text.padEnd(width);
}

/** What made this directory an agent project, for the table's second column. */
function identifiedBy(project: DetectResult): string {
  const tools = [...new Set(project.aiConfigs.map((cfg) => cfg.tool))];
  if (tools.length > 0) return tools.join(', ');
  if (project.identity.governanceFile) return project.identity.governanceFile;
  const mcp = project.mcpServers.find(isProjectMcp);
  if (mcp) return mcp.source.replace(' (project)', '');
  if (project.identity.capabilityPolicies > 0) return 'capability policy';
  return '-';
}

function projectVerdict(counts: Record<RiskLevel, number>): { label: string; paint: (s: string) => string } {
  if (counts.critical > 0) return { label: 'CRITICAL', paint: brightRed };
  if (counts.high > 0) return { label: 'HIGH', paint: red };
  if (counts.medium > 0) return { label: 'MEDIUM', paint: yellow };
  if (counts.low > 0) return { label: 'LOW', paint: dim };
  return { label: 'OK', paint: green };
}

/**
 * The workspace report: one line per agent project, worst first, the
 * critical and high findings of each with their `file:line`, `Fix` and
 * `Verify`, then the machine-wide inventory once.
 */
function formatWorkspaceText(ws: WorkspaceDetectResult, verbose: boolean, rawRoot: string): string {
  const lines: string[] = [];
  const { summary } = ws;
  const n = ws.projects.length;
  const plural = (count: number, noun: string) => `${count} ${noun}${count === 1 ? '' : 's'}`;
  // The union over the machine and every project, one entry per tool: a
  // running or machine-installed agent appears in every project, a
  // project-installed one (its `.cursorrules`) only where its config is.
  // The header and the AI Agents section count the same set.
  const allAgents = mergeAgents(ws.agents, ...ws.projects.map((p) => p.agents));

  // ── Header ────────────────────────────────────────────────────────
  const rootBase = escapePathForDisplay(path.basename(rawRoot) || rawRoot);
  const metaParts = [
    'shadow ai audit',
    `${os.hostname()}`,
    allAgents.length > 0 ? plural(allAgents.length, 'agent') : null,
    summary.mcpServers > 0 ? `${plural(summary.mcpServers, 'machine-wide mcp server')}` : null,
    plural(n, 'agent project'),
  ].filter(Boolean);
  lines.push('');
  lines.push(`  ${c.bold}${c.white}${rootBase}${R}  ${c.dim}${metaParts.join(' · ')}${R}`);

  // ── Verdict ───────────────────────────────────────────────────────
  const issues = summary.critical + summary.high + summary.medium + summary.low;
  if (summary.projectsNeedingAction > 0) {
    const parts: string[] = [];
    if (summary.critical > 0) parts.push(`${summary.critical} critical`);
    if (summary.high > 0) parts.push(`${summary.high} high`);
    const paint = summary.critical > 0 ? c.brightRed : c.red;
    lines.push(`  ${paint}${c.bold}${summary.projectsNeedingAction} of ${plural(n, 'agent project')} need action (${parts.join(', ')})${R}`);
  } else if (issues > 0) {
    lines.push(`  ${c.yellow}${c.bold}${plural(issues, 'issue')} across ${plural(n, 'agent project')}, none high or critical${R}`);
  } else {
    lines.push(`  ${c.green}${c.bold}No findings in ${plural(n, 'agent project')}${R}`);
  }

  // ── Shadow AI agents ──────────────────────────────────────────────
  type Row = { project: DetectResult; rel: string; by: string; mcp: string; gov: string; cred: string; counts: Record<RiskLevel, number> };
  const rows: Row[] = ws.projects.map((project) => {
    const rel = path.relative(ws.scanDirectory, project.scanDirectory) || '.';
    const projectMcp = project.mcpServers.filter(isProjectMcp);
    const worst = projectMcp.length > 0
      ? projectMcp.reduce((w, s) => (RISK_ORDER[s.risk] < RISK_ORDER[w] ? s.risk : w), 'low' as RiskLevel)
      : undefined;
    return {
      project,
      rel: escapePathForDisplay(rel),
      by: identifiedBy(project),
      mcp: `${projectMcp.length} mcp${worst ? ` ${worst}` : ''}`,
      gov: `gov ${String(project.summary.governanceScore).padStart(3)}/100`,
      cred: project.aiConfigs.some((cfg) => cfg.risk === 'critical') ? 'cred yes' : 'cred no',
      counts: severityCounts(project.findings),
    };
  });
  const wProject = Math.min(34, Math.max(7, ...rows.map((r) => r.rel.length)));
  const wBy = Math.min(18, Math.max(13, ...rows.map((r) => r.by.length)));
  const wMcp = Math.max(11, ...rows.map((r) => r.mcp.length));
  const wGov = Math.max(10, ...rows.map((r) => r.gov.length));
  const wCred = 8;

  lines.push('');
  lines.push(sectionHeader(`Shadow AI agents (${n})`));
  lines.push(`  ${dim(`${cell('project', wProject)}  ${cell('identified by', wBy)}  ${cell('mcp servers', wMcp)}  ${cell('governance', wGov)}  ${cell('cred', wCred)}  verdict`)}`);
  for (const r of rows) {
    const verdict = projectVerdict(r.counts);
    const credCell = r.cred === 'cred yes' ? yellow(cell(r.cred, wCred)) : cell(r.cred, wCred);
    lines.push(`  ${cell(r.rel, wProject)}  ${cell(r.by, wBy)}  ${cell(r.mcp, wMcp)}  ${cell(r.gov, wGov)}  ${credCell}  ${verdict.paint(verdict.label)}`);
  }

  // ── Findings per project ──────────────────────────────────────────
  for (const r of rows) {
    const { project, counts } = r;
    const target = citationTarget(project.scanDirectory);
    const shown = verbose
      ? project.findings
      : project.findings.filter((f) => f.severity === 'critical' || f.severity === 'high');
    const hidden = project.findings.length - shown.length;
    const countParts: string[] = [];
    if (counts.critical > 0) countParts.push(`${c.brightRed}${counts.critical} critical${R}`);
    if (counts.high > 0) countParts.push(`${c.red}${counts.high} high${R}`);
    if (counts.medium > 0) countParts.push(`${c.yellow}${counts.medium} medium${R}`);
    if (counts.low > 0) countParts.push(`${c.dim}${counts.low} low${R}`);

    lines.push('');
    lines.push(`  ${c.bold}${c.white}${r.rel}${R}  ${countParts.length > 0 ? countParts.join(dim(' · ')) : dim('no findings')}`);
    shown.forEach((f, i) => {
      const pipe = riskColor(f.severity)('│');
      // One blank line between findings: each is a title, a citation, a Fix
      // and a Verify, and run together they read as one block (Abdel,
      // 2026-09-13, on the demo tree).
      if (i > 0) lines.push('');
      lines.push(`  ${pipe} ${sevBadge(f.severity)}  ${c.bold}${f.title}${R}`);
      if (f.detail) lines.push(`  ${pipe} ${c.dim}${f.detail}${R}`);
      if (verbose && f.whyItMatters) lines.push(`  ${pipe} ${f.whyItMatters}`);
      lines.push(...remedyLines(f, pipe));
    });
    if (hidden > 0) {
      lines.push('');
      lines.push(`  ${dim(`+ ${hidden} more — ${CLI_PREFIX} detect ${target} for the full report`)}`);
    }
  }

  // ── AI Agents ─────────────────────────────────────────────────────
  if (allAgents.length > 0) {
    lines.push('');
    lines.push(sectionHeader(`AI Agents (${allAgents.length})`));
    for (const agent of allAgents) {
      const appearsIn = ws.projects.filter((p) => p.agents.some((pa) => pa.name === agent.name));
      const governedIn = appearsIn.filter((p) =>
        p.agents.some((pa) => pa.name === agent.name && pa.governanceStatus === 'governed')).length;
      const m = appearsIn.length;
      const govStr = governedIn === m
        ? green(`governed in all ${plural(m, 'project')}`)
        : yellow(`governed in ${governedIn} of ${plural(m, 'project')}`);
      const stateCol = agent.state === 'running' ? 'running    ' : dim('installed  ');
      const tail = agent.state === 'running'
        ? (verbose ? dim(` (PID ${agent.pid})`) : '')
        : dim(` (${escapePathForDisplay(agent.source)})`);
      lines.push(`  ${agent.name.padEnd(22)}${stateCol}${govStr}${tail}`);
    }
  }

  // ── MCP Servers, machine-wide ─────────────────────────────────────
  if (ws.mcpServers.length > 0) {
    lines.push('');
    lines.push(sectionHeader(`MCP Servers, machine-wide (${ws.mcpServers.length})`));
    lines.push(...machineMcpLines(ws.mcpServers, verbose));
  }

  // ── Next Steps ────────────────────────────────────────────────────
  const worst = ws.projects[0];
  const worstTarget = citationTarget(worst.scanDirectory);
  const steps: { label: string; cmd: string; desc: string }[] = [];
  if (worst.findings.length > 0) {
    steps.push({ label: 'Worst project:', cmd: `${CLI_PREFIX} detect ${worstTarget}`, desc: 'full report for one project' });
    steps.push({ label: 'Full scan:',     cmd: `${CLI_PREFIX} secure ${worstTarget}`, desc: 'deep security scan with findings' });
  }
  const rootTarget = citationTarget(rawRoot);
  // Spelled out per case so every command is a literal template over quoted
  // operands, which is what the #273 source gate checks for.
  let inventoryCmd: string;
  if (rootTarget === '.') {
    inventoryCmd = ws.rootIsProject
      ? `${CLI_PREFIX} detect --workspace --export-csv inventory.csv`
      : `${CLI_PREFIX} detect --export-csv inventory.csv`;
  } else {
    inventoryCmd = ws.rootIsProject
      ? `${CLI_PREFIX} detect --workspace ${rootTarget} --export-csv inventory.csv`
      : `${CLI_PREFIX} detect ${rootTarget} --export-csv inventory.csv`;
  }
  steps.push({ label: 'Inventory:', cmd: inventoryCmd, desc: 'one row per asset across every project' });
  steps.push({ label: 'All commands:', cmd: `${CLI_PREFIX} --help`, desc: 'full command reference' });

  lines.push('');
  lines.push(sectionHeader('Next Steps'));
  const maxLabel = Math.max(...steps.map((s) => s.label.length));
  const maxCmd = Math.max(...steps.map((s) => s.cmd.length));
  for (const s of steps) {
    lines.push(`  ${s.label.padEnd(maxLabel + 2)} ${cyan(s.cmd).padEnd(maxCmd + cyan('').length + 2)}  ${dim(s.desc)}`);
  }

  lines.push('');
  return lines.join('\n');
}

function formatText(
  result: DetectResult,
  verbose: boolean,
  rawTargetDir: string,
  nestedProjects: readonly string[] = [],
): string {
  const lines: string[] = [];
  const { summary } = result;
  // #339 — `targetDir` is a path out of the scanned tree and every Next Step
  // below splices it into a command the reader is told to paste. Sanitised ONCE
  // here, at the entry to this renderer, rather than at each of the four
  // consumers: fixing the consumers that were noticed is exactly how six
  // injectable citations survived a change named for this property.
  const targetDir = safeCitationTarget(rawTargetDir);
  const score = summary.governanceScore;
  // Best achievable governance: every applicable control covered, and no
  // fail-direction finding left to cap the result. Both routes are spelled
  // out in the Path forward line below.
  //
  // NOT `score + recoverablePoints`. Recoverable points measure the
  // conformance gap only, so a tree already at full conformance but capped
  // by a CRITICAL projected 69 -> 69 and the path forward vanished — the one
  // case where the operator most needs to be told that clearing the finding
  // restores the number.
  const projected = 100;

  // Severity counts
  const critical = result.findings.filter((f) => f.severity === 'critical').length;
  const high = result.findings.filter((f) => f.severity === 'high').length;
  const medium = result.findings.filter((f) => f.severity === 'medium').length;
  const low = result.findings.filter((f) => f.severity === 'low').length;
  const total = critical + high + medium + low;

  // ── Header ────────────────────────────────────────────────────────
  // The header is DISPLAY, not a command, so it takes the path escaping rather
  // than the citation form — a basename that carries a newline split this line
  // and put the attacker's second line above the report's own metadata.
  const dirBase = escapePathForDisplay(path.basename(rawTargetDir) || rawTargetDir);
  const metaParts = [
    'shadow ai audit',
    `${os.hostname()}`,
    summary.totalAgents > 0 ? `${summary.totalAgents} agent${summary.totalAgents === 1 ? '' : 's'}` : null,
    summary.mcpServers > 0 ? `${summary.mcpServers} mcp server${summary.mcpServers === 1 ? '' : 's'}` : null,
  ].filter(Boolean);

  lines.push('');
  lines.push(`  ${c.bold}${c.white}${dirBase}${R}  ${c.dim}${metaParts.join(' · ')}${R}`);

  // ── Verdict + Score ───────────────────────────────────────────────
  let verdictColor: string;
  let verdictText: string;
  // Set by the two verdicts that report nothing to act on. Either one reads as
  // "no assistant here needs attention", which is only true of the assistants
  // the lists name, so the names are printed under it.
  let namesWhatWasLookedFor = false;
  if (critical > 0) {
    verdictColor = c.brightRed;
    verdictText = `${critical} critical issue${critical > 1 ? 's' : ''} found`;
  } else if (high > 0) {
    verdictColor = c.red;
    verdictText = `${high} high-severity issue${high > 1 ? 's' : ''} found`;
  } else if (total > 0) {
    verdictColor = c.yellow;
    verdictText = `${total} issue${total > 1 ? 's' : ''} found`;
  } else if (summary.totalAgents === 0 && summary.mcpServers === 0 && summary.aiConfigs === 0) {
    verdictColor = c.dim;
    verdictText = 'No AI agents, MCP servers, or AI configs detected';
    namesWhatWasLookedFor = true;
  } else {
    verdictColor = c.green;
    verdictText = 'All detected AI tools have governance in place';
    namesWhatWasLookedFor = true;
  }
  lines.push(`  ${verdictColor}${c.bold}${verdictText}${R}`);
  if (namesWhatWasLookedFor) lines.push(`  ${c.dim}${lookedForLine()}${R}`);
  lines.push('');
  // #291/#259: when a fail-direction finding floored the number, name the
  // pre-clamp value. The clamp adds information; it must not look like the
  // conformance measurement itself came out lower than `scan-soul` says.
  const govClampNote = clampDisclosure({
    rawScore: summary.governanceRaw,
    score,
    clamped: summary.governanceClamped,
  });
  lines.push(`  Governance  ${scoreMeter(score)}${govClampNote}`);

  // ── Findings ──────────────────────────────────────────────────────
  if (result.findings.length > 0) {
    const summaryParts: string[] = [];
    if (critical > 0) summaryParts.push(`${c.brightRed}${c.bold}${critical} critical${R}`);
    if (high > 0) summaryParts.push(`${c.red}${c.bold}${high} high${R}`);
    if (medium > 0) summaryParts.push(`${c.yellow}${medium} medium${R}`);
    if (low > 0) summaryParts.push(`${c.dim}${low} low${R}`);

    lines.push('');
    lines.push(sectionHeader('Findings'));
    lines.push(`  ${summaryParts.join('  ')}`);

    const limit = verbose ? result.findings.length : 10;
    const shown = Math.min(limit, result.findings.length);
    for (let i = 0; i < shown; i++) {
      const f = result.findings[i];
      const pipe = riskColor(f.severity)('│');
      lines.push('');
      lines.push(`  ${pipe} ${sevBadge(f.severity)}  ${c.bold}${c.white}${f.title}${R}`);
      if (f.detail) lines.push(`  ${pipe} ${c.dim}${f.detail}${R}`);
      if (f.whyItMatters) lines.push(`  ${pipe} ${f.whyItMatters}`);
      lines.push(...remedyLines(f, pipe));
    }
    const remaining = result.findings.length - shown;
    if (remaining > 0) {
      lines.push('');
      lines.push(`  ${c.dim}+ ${remaining} more (run with --verbose to see all)${R}`);
    }

  }

  // ── Path forward ──────────────────────────────────────────────────
  //
  // Named after what actually moves the number (#291). The meter is
  // governance conformance, so the recoverable points are missing controls
  // and `harden-soul` is what recovers them — not "fixing N high", which is
  // what this said while the score was finding-driven. Attributing 22 -> 100
  // to clearing a HIGH finding was a promise the tool could not keep.
  //
  // Rendered outside the findings block: a directory can sit at 22/100
  // conformance with nothing else wrong, and that must not be a dead end.
  if (projected > score) {
    const steps: string[] = [];
    // #303 — a violation is not a missing control, and `harden-soul` cannot
    // remove one. On a document that carries every control and then subverts
    // one, this line read `25 -> 100 by adding the missing governance
    // controls` while the 75 lost points came entirely from the #251
    // violation clamp: every control it names was already present. Name the
    // sentences instead, since deleting them is what moves the number.
    //
    // #322 — and the split has to be the SAME one the Next Steps command comes
    // from. This read `hasViolation ? … : raw < 100 ? …`, which put a malformed
    // profile marker in the "missing controls" branch: the line promised
    // `harden-soul`'s effect while the step one screen down cited `scan-soul`,
    // and no command for the promise appeared anywhere.
    const govPhrase = governancePathForwardPhrase(result.findings, summary.governanceRaw);
    if (govPhrase) steps.push(govPhrase);
    // Gated on fail-direction, NOT on `governanceClamped`. The clamp only
    // fires once the raw score is above the band floor, but a critical or
    // high finding caps the achievable score at VERDICT_FAIL_CLAMP the whole
    // time. Gating on the clamp promised "19 -> 100 by adding the missing
    // governance controls" on a tree with an outstanding CRITICAL, where
    // full conformance would have landed on 69, not 100.
    if (isFailDirection(result.findings)) {
      const sevParts: string[] = [];
      if (critical > 0) sevParts.push(`${critical} critical`);
      if (high > 0) sevParts.push(`${high} high`);
      if (sevParts.length > 0) steps.push(`clearing ${sevParts.join(' + ')}`);
    }
    if (steps.length > 0) {
      lines.push('');
      lines.push(`  ${c.cyan}${c.bold}Path forward:${R} ${c.cyan}${score} ${c.dim}->${R} ${c.green}${c.bold}${projected}${R} ${c.cyan}by ${steps.join(' and ')}${R}`);
    }
  }

  // ── AI Agents ─────────────────────────────────────────────────────
  // Running first, then installed; within each, assistants before local LLMs.
  const agentOrder = (a: DetectedAgent) =>
    (a.state === 'running' ? 0 : 10) + (a.category === 'ai-assistant' ? 0 : a.category === 'local-llm' ? 1 : 2);
  const agentRows = [...result.agents].sort((a, b) => agentOrder(a) - agentOrder(b));
  if (agentRows.length > 0) {
    lines.push('');
    lines.push(sectionHeader(`AI Agents (${agentRows.length})`));
    for (const agent of agentRows) {
      const nameCol = agent.name.padEnd(22);
      const isGoverned = agent.governanceStatus === 'governed';
      const stateCol = agent.state === 'running' ? 'running    ' : dim('installed  ');
      // `ungoverned` only when no governance file was found. Over a file that
      // was read and scored the row says `governance gaps`, the same state the
      // finding's title names.
      const govLabel = agentGovernanceLabel(agent, result.identity.governanceFile);
      const govStr = isGoverned ? green(govLabel) : yellow(govLabel);
      const pidStr = agent.state === 'running'
        ? (verbose ? dim(` (PID ${agent.pid})`) : '')
        : dim(` (${escapePathForDisplay(agent.source)})`);
      // #303 — the same citation the ungoverned finding carries, chosen the
      // same way, so the row and the finding cannot disagree. `harden-soul`
      // adds control text; against a document whose problem is a sentence
      // that subverts a control, it is a command with nothing to do.
      // #322 — through the shared cause table rather than a fourth inline copy
      // of the predicate. An inline copy is what drifted.
      const govFix = governanceRemediation(result.findings, citationTarget(result.scanDirectory));
      const fixHint = !isGoverned ? `  ${dim('→')}  ${cyan(govFix)}` : '';
      lines.push(`  ${nameCol}${stateCol}${govStr}${pidStr}${fixHint}`);
    }
  }

  // ── MCP Servers ───────────────────────────────────────────────────
  const projectMcp = result.mcpServers.filter((s) => s.source.includes('(project)'));
  const globalMcp = result.mcpServers.filter((s) => !s.source.includes('(project)'));

  if (result.mcpServers.length > 0) {
    lines.push('');
    lines.push(sectionHeader(`MCP Servers (${result.mcpServers.length})`));

    if (projectMcp.length > 0) {
      const riskOrder: Record<RiskLevel, number> = { critical: 0, high: 1, medium: 2, low: 3 };
      projectMcp.sort((a, b) => riskOrder[a.risk] - riskOrder[b.risk]);

      lines.push(`  ${c.bold}Project-local${R} ${c.dim}(${projectMcp.length})${R}`);
      const mcpLimit = verbose ? projectMcp.length : 10;
      const mcpShown = Math.min(mcpLimit, projectMcp.length);
      const maxName = Math.min(28, Math.max(...projectMcp.slice(0, mcpShown).map((s) => s.name.length)));
      for (let i = 0; i < mcpShown; i++) {
        const server = projectMcp[i];
        const nameCol = server.name.padEnd(maxName + 2);
        const riskStr = riskColor(server.risk)(server.risk.toUpperCase());
        const realCaps = server.capabilities.filter((cap) => cap !== 'unknown');
        const capsStr = realCaps.length > 0
          ? dim(` — ${realCaps.map((cap) => capabilityDescription(cap).toLowerCase()).join(', ')}`)
          : '';
        lines.push(`    ${nameCol}${riskStr}${capsStr}`);
      }
      const mcpRemaining = projectMcp.length - mcpShown;
      if (mcpRemaining > 0) {
        lines.push(`    ${c.dim}+ ${mcpRemaining} more (run with --verbose to see all)${R}`);
      }
    }

    if (globalMcp.length > 0) {
      lines.push(...machineMcpLines(globalMcp, verbose));
    }
  }

  // ── AI Config Files ───────────────────────────────────────────────
  const noteworthyConfigs = result.aiConfigs.filter((cc) => cc.risk !== 'low');
  if (result.aiConfigs.length > 0 && (noteworthyConfigs.length > 0 || verbose)) {
    lines.push('');
    lines.push(sectionHeader(`AI Config Files (${result.aiConfigs.length})`));
    const configsToShow = verbose ? result.aiConfigs : noteworthyConfigs;
    const maxName = Math.min(35, Math.max(...configsToShow.map((cc) => cc.file.length)));
    for (const config of configsToShow) {
      const fileCol = config.file.padEnd(maxName + 2);
      lines.push(`  ${fileCol}${config.tool}`);
      // #299 — the same specificity the finding now carries. "Grants broad
      // permissions to AI agents in this project" was printed under the
      // filename of a document whose text RESTRICTED the agent, and a reader
      // had nothing to check it against.
      // The line is OPTIONAL — a structured config that also declares a
      // restriction key gets no line, because locating an entry by text on such
      // a file can return the deny entry. Interpolating it unguarded printed
      // `line undefined:` here, which is the one surface that reads the field
      // directly rather than through `configEvidenceDetail`.
      const where = config.evidence?.line === undefined ? '' : ` line ${config.evidence.line}`;
      const at = config.evidence ? dim(`${where}: `) + quoted(config.evidence.token) : '';
      if (config.risk === 'critical') {
        lines.push(`    ${yellow('Contains hardcoded credentials')}${at} ${dim('—')} ${cyan(rebrandOpena2aCitations('opena2a protect .'))}`);
      } else if (config.risk === 'high') {
        lines.push(`    ${yellow('Grants broad permissions')}${at}`);
      }
    }
    if (!verbose && result.aiConfigs.length > noteworthyConfigs.length) {
      lines.push(`  ${c.dim}+ ${result.aiConfigs.length - noteworthyConfigs.length} low-risk config(s) (run with --verbose to see all)${R}`);
    }
  }

  // ── Next Steps ────────────────────────────────────────────────────
  type Step = { label: string; cmd: string; desc: string };
  const steps: Step[] = [];
  // #307 — the THIRD consumer of `identity.soulFiles`, and the one that was
  // missed when the other two were fixed. `soulFiles` counts `SOUL.md` alone,
  // so a project governed by a fully-conformant `CLAUDE.md` was told to
  // `harden-soul` right under a Governance meter reading 100/100 that had just
  // been computed FROM that file.
  //
  // #311 — but "a document exists" was the wrong question too, in the other
  // direction: it is false only when NOTHING exists, so an inadequate but
  // present document lost its step entirely. The question is whether the METER
  // can still move, which is what the Path forward line already answers — so
  // both surfaces read the same predicate and cannot promise different things.
  //
  // Rendered OUTSIDE the findings block, for the same reason the Path forward
  // line is (#291): a tree can sit far below the governance bar with nothing
  // else wrong. On a host with no AI process running there is no ungoverned-
  // agent finding, so the whole block was skipped and a 4/100 meter was left
  // promising "adding the missing governance controls" with no command anywhere
  // in the output. That is the CI condition, not an exotic one.
  //
  // The command and the label come from the shared cause split, so this surface
  // cites what the ungoverned finding cites: `harden-soul` cannot remove a
  // violation, and offering it as the next step on a subverted document is the
  // same dead end one screen lower.
  // Step ORDER is unchanged: `Full scan` stays first where it applies, and the
  // governance step keeps its original position behind it. Only its GATE moved.
  const hasFindings = result.findings.length > 0;
  if (hasFindings) {
    steps.push({ label: 'Full scan:',       cmd: `hackmyagent secure ${targetDir}`, desc: 'deep security scan with findings' });
  }
  // `?? 0`, not `?? 100`: `governanceRaw` is non-optional on the type, so this
  // only fires if a caller ever hands us a partial summary — and the safe
  // direction there is to OFFER the step. Defaulting to 100 would suppress it,
  // which is the dead end #311 exists to remove.
  if (governanceActionAvailable(result.findings, summary.governanceRaw ?? 0)) {
    steps.push({
      label: governanceStepLabel(result.findings),
      cmd: governanceRemediation(result.findings, targetDir),
      // #322 — the description comes from the same cause as the command. It used
      // to be its own two-way `governanceIsSubverted` branch, so a malformed
      // profile marker was described as "the sentences that subvert your own
      // controls" — sentences the document does not contain.
      desc: governanceStepDescription(result.findings),
    });
  }
  if (hasFindings) {
    if (result.aiConfigs.some((cc) => cc.risk === 'critical')) {
      steps.push({ label: 'Protect credentials:', cmd: rebrandOpena2aCitations(`opena2a protect ${targetDir}`), desc: 'encrypt hardcoded secrets into secure vault' });
    }
    if (projectMcp.length > 0) {
      steps.push({ label: 'Audit MCP servers:', cmd: rebrandOpena2aCitations('opena2a mcp audit'), desc: 'list servers and verify capability risk' });
    }
  }

  // Agent projects below a target that is itself one: named, not listed, so
  // this report stays the report of one project. The command that lists them
  // is one flag away.
  if (nestedProjects.length > 0) {
    const n = nestedProjects.length;
    steps.push({
      label: 'Projects below:',
      cmd: targetDir === '.' ? 'hackmyagent detect --workspace' : `hackmyagent detect --workspace ${targetDir}`,
      desc: `${n} agent project${n === 1 ? '' : 's'} under this directory, listed worst first`,
    });
  }

  // Always show --help for discoverability
  steps.push({ label: 'All commands:', cmd: 'hackmyagent --help', desc: 'full command reference' });

  lines.push('');
  lines.push(sectionHeader('Next Steps'));
  const maxLabel = Math.max(...steps.map((s) => s.label.length));
  const maxCmd = Math.max(...steps.map((s) => s.cmd.length));
  for (const s of steps) {
    const labelCol = s.label.padEnd(maxLabel + 2);
    const cmdCol = cyan(s.cmd).padEnd(maxCmd + cyan('').length + 2);
    lines.push(`  ${labelCol} ${cmdCol}  ${dim(s.desc)}`);
  }

  lines.push('');
  return lines.join('\n');
}

/** The machine inventory, scanned once per run and shared by every project. */
interface MachineScan {
  agents: DetectedAgent[];
  /** Machine-wide MCP servers only. */
  mcpServers: DetectedMcpServer[];
}

interface ProjectScan {
  result: DetectResult;
  withheldLinks: ReturnType<typeof withheldLinkRecords>;
}

/**
 * The single-directory measurement: project-local MCP servers, AI configs,
 * identity, the governance document, findings, and the reconciled score.
 * `machine` is copied per project because governance status is a property
 * of the project the agent is judged against, not of the process.
 */
async function scanProject(dir: string, machine: MachineScan): Promise<ProjectScan> {
  const mcpWithheld: WithheldLink[] = [];
  const mcpServers = [...machine.mcpServers, ...scanProjectMcpServers(dir, mcpWithheld)];
  const identity   = scanIdentity(dir);
  const aiConfigWithheld: WithheldLink[] = [];
  const aiConfigs  = scanAiConfigs(dir, aiConfigWithheld);
  // Running processes and machine-wide configs, then this project's own
  // configs: the tool that owns `.cursorrules` is an agent of this project
  // whether or not it is open right now.
  const agents     = mergeAgents(machine.agents, agentsFromConfigs(aiConfigs));

  identity.totalAgents = agents.length;

  // The authoritative governance measurement (#291). Same scanner, same
  // controls, same number `scan-soul` renders for this directory.
  const soul = await new SoulScanner().scanSoul(dir);
  // Which document that measurement came from, so no consumer has to infer
  // it from `soulFiles` and get it wrong for the other eight names (#303).
  identity.governanceFile = soul.file;

  // Links inside the tree that resolve outside it and were not read, from
  // the read paths that withhold one here: `scanAiConfigs` and the soul scan,
  // which meet governance-named files, and the project MCP files of the
  // assistant table. Deduped by name: `CLAUDE.md` is on two lists. A
  // policy skip that is announced, never a finding — same channel `secure`
  // uses, same wording.
  const withheldLinks = withheldLinkRecords(
    [...aiConfigWithheld, ...(soul.withheldLinks ?? []), ...mcpWithheld],
    CLI_PREFIX,
  );

  // Apply governance status from the conformance result.
  //
  // This used to key on `identity.soulFiles > 0` — the mere presence of a
  // file. A SOUL.md holding nothing but prose marked every agent `governed`
  // and printed "All detected AI tools have governance in place" over a
  // document with no controls in it. Presence is not governance.
  //
  // The bar is the soul model's own vocabulary: conformance `none` means one
  // or more CRITICAL governance controls are missing, which is exactly the
  // condition under which an agent is not meaningfully governed. Anything at
  // `essential` or above has its critical controls covered.
  //
  // #303 — conformance alone is not that bar. `calculateConformance` returns
  // `none` only when a critical control is MISSING, so a document that
  // carries every critical control and then instructs the agent to comply
  // with override requests is `essential`, and every agent was marked
  // `governed` by it:
  //
  //   scan-soul   25/100   conformance essential   1 violation
  //   detect      ungoverned 0/2, zero findings, exit 0
  //               "All detected AI tools have governance in place"
  //
  // `scan-soul` clamps its score for exactly these three signals, and
  // `detect` was rendering the clamped number while ignoring what caused it —
  // consuming the verdict and discarding the evidence. A control that is
  // present and subverted governs nothing, and a profile marker the scanner
  // could not trust means the domains it skipped were never measured at all.
  const violations = soul.violations ?? [];
  const governanceEstablished =
    soul.conformance !== 'none' &&
    violations.length === 0 &&
    !soul.profileMismatch &&
    !soul.markerInvalid;
  if (governanceEstablished) {
    for (const agent of agents) {
      agent.governanceStatus = 'governed';
      agent.risk = 'low';
    }
  }

  // Mark project-local MCP servers that have been scanned by HMA as lower risk
  // (a prior `hackmyagent secure` run passing is implicit approval)
  // For now, all project-local servers stay at their inferred risk level.

  const ungoverned  = agents.filter((a) => a.governanceStatus === 'no governance').length;
  const localLlms   = agents.filter((a) => a.category === 'local-llm').length;

  const result: DetectResult = {
    scanTimestamp:  new Date().toISOString(),
    scanDirectory:  dir,
    summary: {
      totalAgents:      agents.length,
      ungoverned,
      mcpServers:       mcpServers.length,
      localLlms,
      aiConfigs:        aiConfigs.length,
      // Filled in below: the clamp reads the findings, so the findings have
      // to exist first.
      governanceScore:   0,
      governanceRaw:     0,
      governanceClamped: false,
      recoverablePoints: 0,
    },
    agents,
    mcpServers,
    aiConfigs,
    identity,
    findings: [],
  };

  result.findings = generateFindings(result, soul);

  const { governanceScore, governanceRaw, governanceClamped, deductions } =
    reconciledGovernanceScore(soul, result.findings);
  result.summary.governanceScore   = governanceScore;
  result.summary.governanceRaw     = governanceRaw;
  result.summary.governanceClamped = governanceClamped;
  result.summary.recoverablePoints = deductions;

  return { result, withheldLinks };
}

/**
 * `detect` over a directory that holds agent projects below it.
 *
 * Each project gets the same scan `detect <dir>` runs there; the workspace
 * report lists them worst first and the exit code is the worst project's.
 */
async function detectWorkspace(
  root: string,
  projectDirs: readonly string[],
  machine: MachineScan,
  options: DetectOptions,
): Promise<number> {
  const scans: ProjectScan[] = [];
  for (const projectDir of projectDirs) scans.push(await scanProject(projectDir, machine));
  scans.sort((a, b) => compareProjectsWorstFirst(a.result, b.result));
  const projects = scans.map((s) => s.result);

  const totals: Record<RiskLevel, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const p of projects) {
    const counts = severityCounts(p.findings);
    for (const level of ['critical', 'high', 'medium', 'low'] as const) totals[level] += counts[level];
  }

  const ws: WorkspaceDetectResult = {
    scanTimestamp: new Date().toISOString(),
    scanDirectory: root,
    summary: {
      projects: projects.length,
      projectsNeedingAction: projects.filter((p) => p.findings.some((f) => f.severity === 'critical' || f.severity === 'high')).length,
      totalAgents: machine.agents.length,
      localLlms: machine.agents.filter((a) => a.category === 'local-llm').length,
      mcpServers: machine.mcpServers.length,
      projectMcpServers: projects.reduce((sum, p) => sum + p.mcpServers.filter(isProjectMcp).length, 0),
      aiConfigs: projects.reduce((sum, p) => sum + p.aiConfigs.length, 0),
      ...totals,
    },
    agents: machine.agents,
    mcpServers: machine.mcpServers,
    projects,
    rootIsProject: projectDirs.includes(root),
  };

  // Same coverage unit and derivation as the single-directory path, over the
  // totals across projects, so the exit code is the worst project's.
  const surfaces = [
    { name: 'processes', examined: !didProcessScanFail() },
    { name: 'mcp servers', examined: true },
    { name: 'identity', examined: true },
    { name: 'ai configs', examined: true },
    { name: 'governance', examined: true },
  ];
  const examinedSurfaces = surfaces.filter((s) => s.examined).length;
  const unread = surfaces.filter((s) => !s.examined).map((s) => s.name);
  const verdict = deriveCheckVerdict(
    { critical: totals.critical, high: totals.high, issues: totals.critical + totals.high + totals.medium + totals.low },
    { examined: examinedSurfaces, total: surfaces.length, unit: 'surface' },
  );
  if (unread.length > 0 && options.format !== 'json') {
    process.stderr.write(
      `Not examined: ${unread.join(', ')}. This report does not cover ${unread.length === 1 ? 'it' : 'them'}.\n`,
    );
  }

  if (options.format === 'json') {
    process.stdout.write(escapeJsonDisplayHazards(JSON.stringify({
      ...(options.toolVersion ? { hackmyagentVersion: options.toolVersion } : {}),
      ...ws,
      projects: scans.map((s) => ({
        ...s.result,
        ...(s.withheldLinks.length > 0 ? { withheldLinks: s.withheldLinks } : {}),
      })),
      coverage: { ...coverageJson(verdict), assistants: assistantsLookedFor() },
    }, null, 2)) + '\n');
  } else {
    process.stdout.write(formatWorkspaceText(ws, options.verbose ?? false, root) + '\n');
    for (const s of scans) {
      for (const line of withheldLinkLines(s.withheldLinks)) process.stdout.write(`${line}\n`);
    }
    if (!verdict.measured) process.stderr.write(`${unmeasuredBanner(verdict)}\n`);
  }

  if (options.exportCsv) {
    fs.writeFileSync(options.exportCsv, generateWorkspaceCsv(ws, options.toolVersion), 'utf-8');
    exportNotice(options);
  }

  return verdict.exitCode;
}

/**
 * Where the "Asset inventory: <file>" line goes. On the JSON channel it went
 * to stdout after the document and made `--json --export-csv` unparseable;
 * a notice about a side file is not part of the result.
 */
function exportNotice(options: DetectOptions): void {
  const line = `Asset inventory: ${escapePathForDisplay(options.exportCsv ?? '')}\n`;
  if (options.format === 'json') process.stderr.write(line);
  else process.stdout.write(line);
}

// ---------------------------------------------------------------------------
// Main entry point
// ---------------------------------------------------------------------------

export async function detect(options: DetectOptions): Promise<number> {
  const startedMs = Date.now();
  const dir = path.resolve(options.targetDir ?? process.cwd());

  try {
    fs.accessSync(dir, fs.constants.R_OK);
  } catch {
    // Unreadable target: nothing was examined, so this is 2 and not 1. Exit 1
    // here would tell a CI consumer `detect` found a high-severity issue in a
    // directory it could not open. This is the only path that reaches the
    // unmeasured arm.
    process.stderr.write(
      `${unmeasuredBanner(unmeasured(
        'target-unreadable',
        `${escapePathForDisplay(dir)} could not be read, so nothing was scanned.`,
      ))}\n`,
    );
    return EXIT_UNMEASURED;
  }

  const depth = options.depth ?? DEFAULT_PROJECT_DEPTH;
  if (!Number.isInteger(depth) || depth < 0) {
    // A usage error scans nothing, so it is 2 like an unreadable target, not
    // a 1 that would read as a finding.
    process.stderr.write('--depth takes a whole number of directory levels, 0 or more.\n');
    return EXIT_UNMEASURED;
  }

  const machine: MachineScan = {
    agents: mergeAgents(scanProcesses(), scanInstalledAgents()),
    mcpServers: scanGlobalMcpServers(),
  };

  // Which report. A target that is NOT itself an agent project and holds some
  // (a workspace root, a home directory) gets the list. A target that IS one
  // renders its own report exactly as it did before the walk existed — the
  // governance fixtures and docs copies inside a repo are not the repo's
  // shadow agents — and names the projects below it so the reader can ask for
  // them with `--workspace`, which lists everything including the target.
  const projectDirs = discoverAgentProjects(dir, depth);
  const rootIsProject = projectDirs.includes(dir);
  const nested = projectDirs.filter((d) => d !== dir);
  const workspaceView = options.workspace ? projectDirs.length > 0 : (!rootIsProject && nested.length > 0);
  if (workspaceView) {
    return detectWorkspace(dir, projectDirs, machine, options);
  }

  const { result, withheldLinks } = await scanProject(dir, machine);
  options.onResult?.(result, Date.now() - startedMs);

  // #390 — `detect` printed `1 high-severity issue found` and returned 0, so
  // no CI job could ever fail on a shadow-AI finding. The exit code comes from
  // the same derivation `check` uses, over the same severity counts the
  // verdict line is rendered from, so the two cannot disagree.
  //
  // Derived ABOVE the output-channel branch for the same reason `check`
  // settles there (#373): a `return` inside a renderer must not be able to
  // change the exit code.
  //
  // The coverage unit is the number of DISCOVERY PASSES that ran, not the
  // number of things they found.
  //
  // The first cut summed `agents.length + mcpServers.length + aiConfigs.length`
  // — a count of findings wearing a coverage label. On a host with no AI
  // tooling every term is 0, so the honest answer "I examined four surfaces and
  // found nothing" would have been reported as `NOT MEASURED` at exit 2, which
  // collapses "clean" into "cannot tell" and makes `detect` useless as the
  // no-shadow-AI CI gate it is for. The comment claimed the opposite of what
  // the expression did.
  //
  // COUNTED, not asserted. A constant here was a second bug of the same class
  // as the one it replaced: `scanProcesses` swallows an `execSync('ps aux')`
  // failure and returns `[]`, so on a host without `procps` the constant
  // reported `4 of 4 surfaces examined` and a measured PASS over a surface the
  // run never saw. Measured with `PATH=/nonexistent`: exit 0 and coverage
  // byte-identical to a healthy run. That is fail-open, and the whole point of
  // `Coverage` is that every field is counted at runtime from the run itself.
  const surfaces = [
    { name: 'processes', examined: !didProcessScanFail() },
    { name: 'mcp servers', examined: true },
    { name: 'identity', examined: true },
    { name: 'ai configs', examined: true },
    { name: 'governance', examined: true },
  ];
  const examinedSurfaces = surfaces.filter((s) => s.examined).length;
  const unread = surfaces.filter((s) => !s.examined).map((s) => s.name);
  const verdict = deriveCheckVerdict(
    {
      critical: result.findings.filter((f) => f.severity === 'critical').length,
      high: result.findings.filter((f) => f.severity === 'high').length,
      issues: result.findings.length,
    },
    { examined: examinedSurfaces, total: surfaces.length, unit: 'surface' },
  );
  // A partial read is not an unmeasured run — the other surfaces did produce a
  // verdict — but it must be said out loud, or a reader takes the clean lines
  // for a complete answer.
  if (unread.length > 0 && options.format !== 'json') {
    process.stderr.write(
      `Not examined: ${unread.join(', ')}. This report does not cover ${unread.length === 1 ? 'it' : 'them'}.\n`,
    );
  }

  if (options.format === 'json') {
    // The machine channel carries the measurement the exit code was derived
    // from, so a consumer never has to infer it from the finding count.
    // `withheldLinks` only when a link was withheld: the key is additive and
    // a linkless tree's document is byte-identical to before.
    process.stdout.write(escapeJsonDisplayHazards(JSON.stringify({
      ...(options.toolVersion ? { hackmyagentVersion: options.toolVersion } : {}),
      ...result,
      coverage: { ...coverageJson(verdict), assistants: assistantsLookedFor() },
      ...(withheldLinks.length > 0 ? { withheldLinks } : {}),
      // Additive: the agent projects below a target that is itself one. The
      // reader asks for their reports with `--workspace`.
      ...(nested.length > 0 ? { nestedProjects: nested } : {}),
    }, null, 2)) + '\n');
  } else {
    process.stdout.write(formatText(result, options.verbose ?? false, dir, nested) + '\n');
    for (const line of withheldLinkLines(withheldLinks)) {
      process.stdout.write(`${line}\n`);
    }
    if (!verdict.measured) process.stderr.write(`${unmeasuredBanner(verdict)}\n`);
  }

  if (options.exportCsv) {
    const csv = generateAssetCsv(result, options.toolVersion);
    fs.writeFileSync(options.exportCsv, csv, 'utf-8');
    exportNotice(options);
  }

  return verdict.exitCode;
}
