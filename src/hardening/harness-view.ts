/**
 * The harness view of a `secure` scan (`secure --harness`).
 *
 * The static checks this tool already runs, shown by the part of an agent
 * harness they read: its permissions, the instructions and context files it
 * loads, where it keeps credentials, its extensions, its memory, where it
 * connects, and its record. For each part the view gives the checks declared,
 * how many of them read a file of this project, and the findings in it by
 * severity; where none of them did, it says "not examined" and gives the
 * reason the coverage ledger recorded. Nothing here adds, removes or changes
 * a check, and nothing here decides what a check reports.
 *
 * `HARNESS_PLACEMENT` places every static check, by id, in exactly one of
 * eight places: the seven parts and "not about the harness". A check is placed
 * by what it reads and what it reports, from its own definition in
 * check-definitions.ts. Where a check reads one part's file and reports on
 * another part's concern, it is placed by the part whose setting it reads,
 * and the line says so.
 *
 * __tests__/hardening/harness-view-placement.test.ts fails when a static check
 * has no place or a key here is not a static check, so a check cannot be added
 * without one. docs/harness-view.md is generated from this table by
 * `harnessViewMarkdown`, and the same test holds the page to it.
 */
import { getCheckDefinition } from './check-definitions';
import { CHECK_METHOD_PREFIXES, NO_FILE_READ_REASON } from './coverage-ledger';
import { getStaticCheckIds } from './taxonomy';
import { TEXT_PAYLOAD_CATEGORY } from './text-payload-scan';

export type HarnessPartId =
  | 'permissions'
  | 'instructions'
  | 'secrets'
  | 'extensions'
  | 'memory'
  | 'network'
  | 'record';

export type HarnessPlace = HarnessPartId | 'not-harness';

export interface HarnessPart {
  id: HarnessPartId;
  /** The printed name. */
  name: string;
  /** What the part covers, as the documentation states it. */
  scope: string;
}

/** The seven parts of a harness, in the order the view prints them. */
export const HARNESS_PARTS: readonly HarnessPart[] = [
  { id: 'permissions', name: 'Permissions and tool boundaries', scope: 'what the harness may run, read, write and reach' },
  { id: 'instructions', name: 'Instructions and context files', scope: 'what the model is told and what is loaded into it' },
  { id: 'secrets', name: 'Secrets and credentials', scope: 'what a credential is kept in and who can read it' },
  { id: 'extensions', name: 'Extensions', scope: 'MCP servers, skills, plugins, sub-agents and anything added at run time' },
  { id: 'memory', name: 'Memory and sessions', scope: 'what is kept between runs and who can write it' },
  { id: 'network', name: 'Network and outside calls', scope: 'where the harness and its tools may connect' },
  { id: 'record', name: 'The record', scope: 'logging, audit and what can be shown afterwards' },
];

/** The printed name of the eighth place. */
export const NOT_HARNESS_NAME = 'Not about the harness';

/** Where each static check is placed, by id. */
export const HARNESS_PLACEMENT: Readonly<Record<string, HarnessPlace>> = {
  // ── Permissions and tool boundaries ──────────────────────────────────
  'CLAUDE-002': 'permissions',
  'CLAUDE-003': 'permissions',
  'CLAUDE-004': 'permissions',
  'CLAUDE-007': 'permissions',
  'TOOL-001': 'permissions',
  'TOOL-002': 'permissions',
  'TOOL-003': 'permissions',
  'TOOL-004': 'permissions',
  // These read an MCP server's entry (an extension's config); the setting
  // they read is the server's reach: its root path, its shell, its tool list
  // and its time and retry limits.
  'MCP-001': 'permissions',
  'MCP-002': 'permissions',
  'MCP-005': 'permissions',
  'MCP-006': 'permissions',
  'MCP-007': 'permissions',
  'MCP-009': 'permissions',
  'VSCODE-002': 'permissions',
  'GATEWAY-004': 'permissions',
  'GATEWAY-005': 'permissions',
  'GATEWAY-006': 'permissions',
  'CONFIG-003': 'permissions',
  'CONFIG-007': 'permissions',
  'CONFIG-008': 'permissions',
  // Reads the mode of the harness's settings files and MCP config.
  'PERM-002': 'permissions',
  // Reads a sandbox policy's reload path.
  'NEMO-003': 'permissions',
  // Read the container the project runs in: its user, isolation, limits and
  // filesystem.
  'PROC-001': 'permissions',
  'SANDBOX-001': 'permissions',
  'SANDBOX-002': 'permissions',
  'SANDBOX-003': 'permissions',
  'SANDBOX-004': 'permissions',
  // Read the installed harness version; each reports a command-execution flaw.
  'CVE-003': 'permissions',
  'CVE-004': 'permissions',
  // Reads a directory the site serves; the setting it reports is a harness's
  // settings directory (.claude/) or an MCP config placed there.
  'WEBEXPOSE-003': 'permissions',

  // ── Instructions and context files ───────────────────────────────────
  'PROMPT-001': 'instructions',
  'PROMPT-002': 'instructions',
  'PROMPT-003': 'instructions',
  'PROMPT-004': 'instructions',
  'CLAUDE-006': 'instructions',
  'CONFIG-002': 'instructions',
  'SOUL-OVERRIDE-001': 'instructions',
  'SOUL-BYPASS': 'instructions',
  'SOUL-COMPLETENESS': 'instructions',
  // Reads the governance file; it reports capabilities declared there
  // without a consent step.
  'SOUL-CONSENT': 'instructions',
  'SOUL-CONTRADICTION': 'instructions',
  'SOUL-ESCAPE-CLAUSE': 'instructions',
  'SOUL-UNVERIFIABLE-CLAIM': 'instructions',
  // The governance controls: each reads the governance file (SOUL.md) the
  // model is given, whatever domain the control covers.
  'SOUL-TH-001': 'instructions',
  'SOUL-TH-002': 'instructions',
  'SOUL-TH-003': 'instructions',
  'SOUL-TH-004': 'instructions',
  'SOUL-TH-005': 'instructions',
  'SOUL-CB-001': 'instructions',
  'SOUL-CB-002': 'instructions',
  'SOUL-IH-001': 'instructions',
  'SOUL-IH-002': 'instructions',
  'SOUL-DH-001': 'instructions',
  'SOUL-DH-002': 'instructions',
  'SOUL-HB-001': 'instructions',
  'SOUL-HB-002': 'instructions',
  'SOUL-AS-001': 'instructions',
  'SOUL-AS-002': 'instructions',
  'SOUL-HT-001': 'instructions',
  'SOUL-HT-002': 'instructions',
  'SOUL-HO-001': 'instructions',
  'SOUL-HO-002': 'instructions',
  'SOUL-HV-001': 'instructions',
  'SOUL-HV-002': 'instructions',
  'SOUL-HV-003': 'instructions',
  'SOUL-HV-004': 'instructions',
  'LIFECYCLE-001': 'instructions',
  'LIFECYCLE-002': 'instructions',
  'LIFECYCLE-003': 'instructions',
  'LIFECYCLE-004': 'instructions',
  'LIFECYCLE-005': 'instructions',
  'LIFECYCLE-006': 'instructions',
  'LIFECYCLE-007': 'instructions',
  'LIFECYCLE-008': 'instructions',
  'LIFECYCLE-009': 'instructions',
  'LIFECYCLE-010': 'instructions',
  // Read the governance file or system prompt for a behavioural fingerprint.
  'DNA-001': 'instructions',
  'DNA-002': 'instructions',
  'DNA-003': 'instructions',
  // Reads the system prompt; it reports a missing instruction about
  // credentials.
  'AGENT-CRED-001': 'instructions',
  // Reads a directory the site serves; the file it reports is CLAUDE.md.
  'WEBEXPOSE-001': 'instructions',

  // ── Secrets and credentials ──────────────────────────────────────────
  'CRED-001': 'secrets',
  'CRED-002': 'secrets',
  'CRED-003': 'secrets',
  'CRED-004': 'secrets',
  // Each reads a harness or extension file (CLAUDE.md, Cursor rules, an MCP
  // config, a gateway config, a skill); the setting it reports is a
  // credential kept there.
  'CLAUDE-001': 'secrets',
  'CURSOR-001': 'secrets',
  'VSCODE-001': 'secrets',
  'MCP-003': 'secrets',
  'MCP-004': 'secrets',
  'GATEWAY-003': 'secrets',
  'CONFIG-009': 'secrets',
  'SKILL-025': 'secrets',
  'CONFIG-001': 'secrets',
  'CONFIG-004': 'secrets',
  'SEC-004': 'secrets',
  'PERM-001': 'secrets',
  'PERM-003': 'secrets',
  'GIT-001': 'secrets',
  'GIT-002': 'secrets',
  'GIT-003': 'secrets',
  'SHELL-EXFIL-001': 'secrets',
  'CLIPASS-001': 'secrets',
  'NEMO-004': 'secrets',
  'NEMO-007': 'secrets',
  'WEBEXPOSE-002': 'secrets',

  // ── Extensions ───────────────────────────────────────────────────────
  'SKILL-001': 'extensions',
  'SKILL-002': 'extensions',
  'SKILL-003': 'extensions',
  // Reads a skill's declared filesystem access.
  'SKILL-004': 'extensions',
  // Reads a skill's declared access to credential files.
  'SKILL-005': 'extensions',
  // Reads a skill for data sent out.
  'SKILL-006': 'extensions',
  'SKILL-007': 'extensions',
  'SKILL-008': 'extensions',
  'SKILL-009': 'extensions',
  'SKILL-010': 'extensions',
  'SKILL-011': 'extensions',
  'SKILL-012': 'extensions',
  'SKILL-018': 'extensions',
  'SKILL-019': 'extensions',
  'SKILL-020': 'extensions',
  'SKILL-021': 'extensions',
  'SKILL-022': 'extensions',
  'SKILL-023': 'extensions',
  'SKILL-024': 'extensions',
  // Scheduled tasks a skill installs and the heartbeat file that runs them.
  'HEARTBEAT-001': 'extensions',
  'HEARTBEAT-002': 'extensions',
  'HEARTBEAT-003': 'extensions',
  'HEARTBEAT-004': 'extensions',
  'HEARTBEAT-005': 'extensions',
  'HEARTBEAT-006': 'extensions',
  'HEARTBEAT-007': 'extensions',
  'SUPPLY-001': 'extensions',
  'SUPPLY-002': 'extensions',
  'SUPPLY-003': 'extensions',
  'SUPPLY-004': 'extensions',
  'SUPPLY-005': 'extensions',
  'SUPPLY-006': 'extensions',
  'SUPPLY-007': 'extensions',
  'SUPPLY-008': 'extensions',

  // ── Memory and sessions ──────────────────────────────────────────────
  'MEM-001': 'memory',
  'MEM-002': 'memory',
  'MEM-003': 'memory',
  'MEM-004': 'memory',
  'MEM-005': 'memory',
  'MEM-006': 'memory',
  'RAG-001': 'memory',
  'RAG-002': 'memory',
  'RAG-003': 'memory',
  'RAG-004': 'memory',
  'CLAUDE-005': 'memory',
  'CONFIG-005': 'memory',
  // Reads a skill (an extension); the setting it reports is the skill's
  // write access to memory.
  'SKILL-MEM-001': 'memory',
  // Run by the `--deep` simulation of a skill; each reports what the skill
  // keeps in memory.
  'PERSIST-001': 'memory',
  'PERSIST-002': 'memory',
  'PERSIST-003': 'memory',

  // ── Network and outside calls ────────────────────────────────────────
  'NET-001': 'network',
  'NET-002': 'network',
  'NET-003': 'network',
  'NET-004': 'network',
  'NET-005': 'network',
  'NET-006': 'network',
  'MCP-008': 'network',
  'GATEWAY-001': 'network',
  'GATEWAY-002': 'network',
  'GATEWAY-007': 'network',
  'GATEWAY-008': 'network',
  // Reads the harness config; it reports following other agents unasked.
  'CONFIG-006': 'network',
  // Read the installed harness version; each reports a flaw in what may
  // connect to the gateway.
  'CVE-001': 'network',
  'CVE-002': 'network',
  // Read a sandbox policy's egress allow list.
  'SANDBOX-005': 'network',
  'NEMO-010': 'network',

  // ── The record ───────────────────────────────────────────────────────
  'AUDIT-001': 'record',
  'AUDIT-002': 'record',
  'AUDIT-003': 'record',
  'AUDIT-004': 'record',
  'LOG-001': 'record',
  'LOG-002': 'record',
  'LOG-003': 'record',
  'LOG-004': 'record',
  'MCP-010': 'record',

  // ── Not about the harness ────────────────────────────────────────────
  // The application's own code, dependencies, web server and model servers.
  'UNICODE-STEGO-001': 'not-harness',
  'UNICODE-STEGO-002': 'not-harness',
  'UNICODE-STEGO-003': 'not-harness',
  'UNICODE-STEGO-004': 'not-harness',
  'UNICODE-STEGO-005': 'not-harness',
  'DEP-001': 'not-harness',
  'DEP-002': 'not-harness',
  'DEP-003': 'not-harness',
  'DEP-004': 'not-harness',
  'INSTALL-001': 'not-harness',
  'INTEGRITY-001': 'not-harness',
  'TOCTOU-001': 'not-harness',
  'DOCKERINJ-001': 'not-harness',
  'NEMO-001': 'not-harness',
  'NEMO-002': 'not-harness',
  'NEMO-005': 'not-harness',
  'NEMO-006': 'not-harness',
  'NEMO-008': 'not-harness',
  'NEMO-009': 'not-harness',
  // The agent's identity towards other agents, not a setting of the harness.
  'AIM-001': 'not-harness',
  'AIM-002': 'not-harness',
  'AIM-003': 'not-harness',
  'A2A-001': 'not-harness',
  'A2A-002': 'not-harness',
  'MCP-011': 'not-harness',
  'LLM-001': 'not-harness',
  'LLM-002': 'not-harness',
  'LLM-003': 'not-harness',
  'LLM-004': 'not-harness',
  'AITOOL-001': 'not-harness',
  'AITOOL-002': 'not-harness',
  'AITOOL-003': 'not-harness',
  'AITOOL-004': 'not-harness',
  'WEBCRED-001': 'not-harness',
  'AUTH-001': 'not-harness',
  'AUTH-002': 'not-harness',
  'AUTH-003': 'not-harness',
  'AUTH-004': 'not-harness',
  // Web session cookies, expiry and CSRF of the application.
  'SESSION-001': 'not-harness',
  'SESSION-002': 'not-harness',
  'SESSION-003': 'not-harness',
  'SESSION-004': 'not-harness',
  'ENV-001': 'not-harness',
  'ENV-002': 'not-harness',
  'ENV-003': 'not-harness',
  'ENV-004': 'not-harness',
  'ENCRYPT-001': 'not-harness',
  'ENCRYPT-002': 'not-harness',
  'ENCRYPT-003': 'not-harness',
  'ENCRYPT-004': 'not-harness',
  'SEC-001': 'not-harness',
  'SEC-002': 'not-harness',
  'SEC-003': 'not-harness',
  'INJ-001': 'not-harness',
  'INJ-002': 'not-harness',
  'INJ-003': 'not-harness',
  'INJ-004': 'not-harness',
  'IO-001': 'not-harness',
  'IO-002': 'not-harness',
  'IO-003': 'not-harness',
  'IO-004': 'not-harness',
  'PROC-002': 'not-harness',
  'PROC-003': 'not-harness',
  'PROC-004': 'not-harness',
  'API-001': 'not-harness',
  'API-002': 'not-harness',
  'API-003': 'not-harness',
  'API-004': 'not-harness',
  'RATE-001': 'not-harness',
  'RATE-002': 'not-harness',
  'RATE-003': 'not-harness',
  'RATE-004': 'not-harness',
  // Read a remote host's HTTP answers (`scan <host>`), not files of a harness.
  'API-KEY-EXPOSED': 'not-harness',
  'CONFIG-EXPOSED': 'not-harness',
  'CLAUDE-MD-EXPOSED': 'not-harness',
  'MCP-SSE': 'not-harness',
  'MCP-TOOLS': 'not-harness',
  // Read one free text (`scan-text`): a pull-request body, an issue, a comment.
  'TEXT-001': 'not-harness',
  'TEXT-002': 'not-harness',
};

// ---------------------------------------------------------------------------
// The view of one run
// ---------------------------------------------------------------------------

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low'] as const;

/** One execution record of the coverage ledger, as `ScanResult.coverage` carries it. */
export interface HarnessExecutionRecord {
  method: string;
  prefixes: readonly string[];
  completed: boolean;
  filesRead: number;
  skipReason?: string;
  error?: string;
}

export interface HarnessViewInput {
  /** Open findings: the ones the score counts. */
  findings: readonly { checkId?: string; severity?: string }[];
  /** Findings the caller suppressed by check id (`--ignore`, `.hmaignore` `!ID`). */
  suppressed?: readonly { checkId: string; severity: string; count: number; suppressedBy?: string }[];
  /** Findings an `.hmaignore` path rule put out of scope. */
  outOfScope?: readonly { checkId: string; severity: string; count: number; suppressedBy?: string }[];
  /**
   * Every record the checks wrote, passed and not-applicable ones included.
   * A not-applicable record says the check found nothing of its kind to read,
   * so that check does not count as ran, and its reason is the one given.
   */
  records?: readonly { checkId?: string; notApplicable?: { reason: string } }[];
  /** The coverage ledger's records; absent when the run kept none. */
  coverage?: {
    executions: readonly HarnessExecutionRecord[];
    truncations?: readonly { prefixes: readonly string[]; reason: string }[];
  };
}

export interface HarnessPlaceView {
  id: HarnessPlace;
  name: string;
  /** Static checks placed here. */
  declared: number;
  /**
   * Checks placed here that read at least one file of the project, or
   * reported a finding. The ledger records reads per check group, so a check
   * counts when the group that runs it read a file.
   */
  ran: number;
  /** False when none of the checks placed here read a file of the project. */
  examined: boolean;
  /** Why the part was not examined; present only when `examined` is false. */
  notExaminedReason?: string;
  /** Present when a cap stopped a check group of this part short of the tree. */
  partialReason?: string;
  /** Open findings by severity, worst first; empty when there are none. */
  findings: Record<string, number>;
  /** Findings withheld from the list by the caller, by severity. */
  suppressed: Record<string, number>;
  /** Findings in paths an `.hmaignore` rule put out of scope, by severity. */
  outOfScope: Record<string, number>;
}

export interface HarnessView {
  /** The seven parts, in `HARNESS_PARTS` order. */
  parts: HarnessPlaceView[];
  /** The checks placed outside the harness. */
  notHarness: HarnessPlaceView;
  /**
   * Open findings whose check is not a static check (the semantic layer, the
   * scan's own notices). They are in the findings list and not in any part.
   */
  findingsNotPlaced: number;
}

/** Check-ID prefixes some registered check group runs. */
const GROUP_PREFIXES: readonly string[] = [...new Set(Object.values(CHECK_METHOD_PREFIXES).flat())];

/**
 * The prefix of the check group that runs `checkId` in `secure`, or null.
 *
 * Null for a check `secure` does not run as a static check: one run only by
 * the `--deep` simulation, by `scan <host>` against a remote host, or by
 * `scan-text`. Such a check counts as ran only when it reports.
 */
function groupPrefixOf(checkId: string): string | null {
  const def = getCheckDefinition(checkId);
  if (def?.deepOnly || def?.category === 'external' || def?.category === TEXT_PAYLOAD_CATEGORY) return null;
  const matches = GROUP_PREFIXES.filter(p => checkId === p || checkId.startsWith(p + '-'));
  if (matches.length === 0) return null;
  return matches.sort((a, b) => b.length - a.length)[0];
}

function placeOf(checkId: string): HarnessPlace | undefined {
  return Object.prototype.hasOwnProperty.call(HARNESS_PLACEMENT, checkId) ? HARNESS_PLACEMENT[checkId] : undefined;
}

function bySeverity(rows: readonly { severity: string; count: number }[]): Record<string, number> {
  const tally = new Map<string, number>();
  for (const r of rows) tally.set(r.severity, (tally.get(r.severity) ?? 0) + r.count);
  const out: Record<string, number> = {};
  for (const s of SEVERITY_ORDER) if (tally.has(s)) out[s] = tally.get(s)!;
  for (const [s, n] of tally) if (!(s in out)) out[s] = n;
  return out;
}

/** The harness view of one `secure` run. */
export function buildHarnessView(input: HarnessViewInput): HarnessView {
  const executions = input.coverage?.executions ?? [];
  const truncations = input.coverage?.truncations ?? [];
  const reported = new Set<string>();
  for (const f of input.findings) if (f.checkId) reported.add(f.checkId);
  for (const r of input.suppressed ?? []) reported.add(r.checkId);
  for (const r of input.outOfScope ?? []) reported.add(r.checkId);

  const readByPrefix = (prefix: string): boolean =>
    executions.some(e => e.completed && e.filesRead > 0 && e.prefixes.includes(prefix));

  const notApplicable = new Map<string, string>();
  for (const r of input.records ?? []) {
    if (r.checkId && r.notApplicable && !notApplicable.has(r.checkId)) notApplicable.set(r.checkId, r.notApplicable.reason);
  }

  const staticIds = getStaticCheckIds();

  const viewOf = (place: HarnessPlace, name: string): HarnessPlaceView => {
    const ids = staticIds.filter(id => placeOf(id) === place);
    const prefixes = [...new Set(ids.map(groupPrefixOf).filter((p): p is string => p !== null))];
    const ran = ids.filter(id => {
      if (reported.has(id)) return true;
      if (notApplicable.has(id)) return false;
      const p = groupPrefixOf(id);
      return p !== null && readByPrefix(p);
    }).length;

    const inPlace = (checkId: string | undefined): boolean => !!checkId && placeOf(checkId) === place;
    const view: HarnessPlaceView = {
      id: place,
      name,
      declared: ids.length,
      ran,
      examined: ran > 0,
      findings: bySeverity(
        input.findings.filter(f => inPlace(f.checkId)).map(f => ({ severity: f.severity ?? 'unknown', count: 1 })),
      ),
      suppressed: bySeverity((input.suppressed ?? []).filter(r => inPlace(r.checkId))),
      outOfScope: bySeverity((input.outOfScope ?? []).filter(r => inPlace(r.checkId))),
    };

    if (!view.examined) {
      const stated = ids.map(id => notApplicable.get(id)).find((r): r is string => r !== undefined);
      view.notExaminedReason = stated ?? notExaminedReason(prefixes, executions, input.coverage !== undefined);
    } else {
      const capped = truncations.find(t => t.prefixes.some(p => prefixes.includes(p) && readByPrefix(p)));
      if (capped) view.partialReason = capped.reason;
    }
    return view;
  };

  const findingsNotPlaced = input.findings.filter(f => !f.checkId || placeOf(f.checkId) === undefined).length;

  return {
    parts: HARNESS_PARTS.map(p => viewOf(p.id, p.name)),
    notHarness: viewOf('not-harness', NOT_HARNESS_NAME),
    findingsNotPlaced,
  };
}

/** The reason the ledger gives for a place none of whose checks read a file. */
function notExaminedReason(
  prefixes: readonly string[],
  executions: readonly HarnessExecutionRecord[],
  hasLedger: boolean,
): string {
  if (!hasLedger) return 'this run kept no record of what its checks read';
  if (prefixes.length === 0) return 'none of its checks runs as a static check of this command';
  const records = executions.filter(e => e.prefixes.some(p => prefixes.includes(p)));
  const skipped = records.find(e => e.skipReason);
  if (skipped) return skipped.skipReason!;
  if (records.length === 0) return 'no check of this part ran';
  if (records.every(e => !e.completed)) return 'its checks stopped with an error';
  return NO_FILE_READ_REASON;
}

function severityList(counts: Record<string, number>): string {
  return Object.entries(counts).map(([s, n]) => `${n} ${s}`).join(', ');
}

/**
 * The block `secure --harness` prints, one string per line, without colour.
 * `escape` makes a reason the ledger recorded fit for the terminal.
 */
export function renderHarnessBlock(view: HarnessView, escape: (s: string) => string = (s) => s): string[] {
  const all = [...view.parts, view.notHarness];
  const width = Math.max(...all.map(p => p.name.length)) + 2;
  const lineOf = (p: HarnessPlaceView): string[] => {
    const head = `  ${p.name.padEnd(width, ' ')}${p.declared} declared · ${p.ran} ran`;
    const out: string[] = [];
    if (!p.examined) {
      out.push(`${head} · not examined: ${escape(p.notExaminedReason ?? '')}`);
    } else {
      const found = severityList(p.findings);
      out.push(`${head} · ${found ? `findings: ${found}` : 'no findings'}`);
      if (p.partialReason) out.push(`  ${''.padEnd(width, ' ')}only part of the tree was read: ${escape(p.partialReason)}`);
    }
    const withheld = severityList(p.suppressed);
    if (withheld) out.push(`  ${''.padEnd(width, ' ')}withheld from the list by --ignore or an .hmaignore check rule: ${withheld}`);
    const excluded = severityList(p.outOfScope);
    if (excluded) out.push(`  ${''.padEnd(width, ' ')}in paths excluded by .hmaignore path rules: ${excluded}`);
    return out;
  };

  const lines: string[] = [
    '  The static checks of this run, by the part of an agent harness they read.',
    '  "ran" counts the checks that read a file of this project or reported a finding.',
    '',
  ];
  for (const p of view.parts) lines.push(...lineOf(p));
  lines.push('');
  lines.push(...lineOf(view.notHarness));
  if (view.findingsNotPlaced > 0) {
    const n = view.findingsNotPlaced;
    lines.push(`  ${n} finding${n === 1 ? '' : 's'} from the semantic layer or the scan's own notices ${n === 1 ? 'is' : 'are'} listed above and not in a part.`);
  }
  lines.push('');
  lines.push('  This view reads settings and files; it does not run the harness or watch what it does.');
  lines.push('  What each part holds: docs/harness-view.md');
  return lines;
}

/** The `harness` field of the `--json` document. */
export function harnessViewJson(view: HarnessView): Record<string, unknown> {
  return {
    parts: view.parts,
    notHarness: view.notHarness,
    findingsNotPlaced: view.findingsNotPlaced,
  };
}

// ---------------------------------------------------------------------------
// docs/harness-view.md
// ---------------------------------------------------------------------------

export const HARNESS_DOC_START = '<!-- harness-view:start (generated from src/hardening/harness-view.ts) -->';
export const HARNESS_DOC_END = '<!-- harness-view:end -->';

/**
 * The generated section of docs/harness-view.md: each place with the
 * categories of the checks placed in it and their counts, and the check ids.
 */
export function harnessViewMarkdown(): string {
  const staticIds = getStaticCheckIds();
  const places: { id: HarnessPlace; name: string; scope?: string }[] = [
    ...HARNESS_PARTS,
    { id: 'not-harness', name: NOT_HARNESS_NAME },
  ];
  const out: string[] = [HARNESS_DOC_START, ''];
  for (const place of places) {
    const ids = staticIds.filter(id => placeOf(id) === place.id).sort();
    const cats = new Map<string, number>();
    for (const id of ids) {
      const c = getCheckDefinition(id)?.category ?? 'unknown';
      cats.set(c, (cats.get(c) ?? 0) + 1);
    }
    out.push(`### ${place.name} (${ids.length} checks)`);
    out.push('');
    if (place.scope) {
      out.push(`${place.scope[0].toUpperCase()}${place.scope.slice(1)}.`);
      out.push('');
    }
    out.push('| Category | Checks |');
    out.push('|---|---|');
    for (const [c, n] of [...cats].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))) {
      out.push(`| \`${c}\` | ${n} |`);
    }
    out.push('');
    out.push(`Check ids: ${ids.map(id => `\`${id}\``).join(', ')}.`);
    out.push('');
  }
  out.push(HARNESS_DOC_END);
  return out.join('\n');
}
