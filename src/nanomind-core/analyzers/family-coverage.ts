/**
 * Which analyzer families actually examined a compiled artifact (#456).
 *
 * `compiledArtifacts` counts files the compiler produced an AST for. The
 * Surfaces and Checks lines printed that number as `N semantic artifact` and
 * `N semantic (NanoMind AST)`, which reads as "the semantic layer looked at N
 * files". On any non-agent artifact those are not the same claim: a `doc.md`
 * carrying an injection payload compiles, routes to `runNonAgentAnalyzers`,
 * and is examined by exactly two of the seven families — capability,
 * governance, scope and prompt analysis never look at it. (One check of the
 * capability family, the injection surface check, now runs on that route on
 * its own; it is recorded by check ID, see `ROUTE_SINGLE_CHECKS`, and the
 * family count stays two.)
 *
 * This module is the measurement behind that disclosure. It is deliberately
 * NOT a second copy of the analyzers' own gates: each family's predicate here
 * either calls the analyzer's own exported gate (`isCodeArtifact`) or is the
 * single definition that the analyzers themselves obey
 * (`nonAgentGateApplies`). A family gate must have one definition, or the
 * disclosure drifts away from the behaviour it describes the first time an
 * analyzer changes its mind.
 *
 * Disclosure only: nothing here raises a finding or changes a severity.
 */

import { CLAUDE_INSTRUCTION_FILE, CURSOR_INSTRUCTION_FILE, CLINE_INSTRUCTION_FILE, WINDSURF_INSTRUCTION_FILE } from '../../assistants';
import type { ArtifactType, SecurityAST } from '../types.js';
import type { ProjectType } from '../../hardening/security-check.js';
import { isCodeArtifact } from './code-analyzer.js';

/**
 * The seven analyzer families `runAllAnalyzers` runs. This is the denominator
 * the disclosure reports against — the most any artifact can be examined by.
 */
export const ANALYZER_FAMILIES = [
  'capabilities',
  'credentials',
  'governance',
  'scope',
  'prompt',
  'code',
  'stego',
] as const;

export type AnalyzerFamily = (typeof ANALYZER_FAMILIES)[number];

/** 7. Derived from the list so the two can never disagree. */
export const ANALYZER_FAMILY_COUNT = ANALYZER_FAMILIES.length;

/**
 * How each family is named in prose. The internal keys are plural and terse
 * (`capabilities`, `stego`); a user-facing sentence needs the analysis's name.
 * One map for the text report and the `--json` shortfall, so the two cannot
 * name a family differently.
 */
export const FAMILY_PROSE: Record<AnalyzerFamily, string> = {
  capabilities: 'capability',
  credentials: 'credential',
  governance: 'governance',
  scope: 'scope',
  prompt: 'prompt',
  code: 'code',
  stego: 'steganography',
};

/** `a, b and c` — an Oxford-comma-free list, matching the CLI's existing prose. */
export function joinProse(items: string[]): string {
  if (items.length <= 1) return items[0] ?? '';
  if (items.length === 2) return `${items[0]} and ${items[1]}`;
  return `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`;
}

/**
 * The clause for checks a route ran on their own, out of a family named as not
 * run. Without it the sentence says capability analysis did not run on a file
 * whose AST-INJECT-001 finding prints below it. Empty when there is none.
 */
export function singleChecksProse(checkIds: readonly string[] | undefined): string {
  if (!checkIds || checkIds.length === 0) return '';
  const noun = checkIds.length === 1 ? 'check' : 'checks';
  return `, apart from the ${noun} ${joinProse([...checkIds])}`;
}

/**
 * The shortfall sentence one coverage class carries on `--json` (#589), so a
 * `familiesExamined` list never stands without it.
 *
 * The first sentence is the analyzer-family line's own wording: how many of
 * the seven families examined the class, which did not run, and the checks a
 * route ran on their own. The second is there because `credentials` in that
 * list is easy to read as "the credentials were checked": it names the
 * semantic credential family and nothing more. The scan's credential coverage
 * is the static credential checks' to report, not this list's.
 *
 * Only ever called for a class short of the full suite; a class every family
 * examined has no shortfall and is counted in `fullyExamined` instead.
 *
 * Disclosure only: no finding, severity or score reads it.
 */
export function familyCoverageShortfall(
  familiesExamined: readonly AnalyzerFamily[],
  artifacts: number,
  singleChecksExamined?: readonly string[],
): string {
  // The distinct set, for the reason `rollUpFamilyCoverage` gives: a repeated
  // family is one family.
  const examined = new Set<AnalyzerFamily>(familiesExamined);
  const subject = artifacts === 1 ? 'this artifact' : 'each of these artifacts';
  const missing = ANALYZER_FAMILIES.filter((f) => !examined.has(f));
  const head =
    examined.size === 0
      ? `no analyzer family examined ${subject}${singleChecksProse(singleChecksExamined)}`
      : `${examined.size} of ${ANALYZER_FAMILY_COUNT} analyzer families examined ${subject} — ` +
        `${joinProse(missing.map((f) => FAMILY_PROSE[f]))} analysis did not run` +
        singleChecksProse(singleChecksExamined);
  if (!examined.has('credentials')) return `${head}.`;
  return (
    `${head}. The credential family listed here is the semantic credential analysis only, ` +
    `not the scan's credential coverage, which the static credential checks report separately.`
  );
}

/**
 * Which orchestration route `runNanoMindScan` sent the artifact down.
 *
 * `not_routed` is the case neither #456 nor its brief anticipated: the bridge
 * leaves `package-lock.json` out of the analyzers with a `continue` BEFORE the
 * analyzer routing, so it is counted in `compiledArtifacts` having reached zero
 * families. A disclosure that only handled 2-of-7 would still be overstating
 * it. Until #1027 the same `continue` also caught every basename beginning
 * with readme, changelog, license, contributing, history or authors, and
 * package.json, tsconfig.json and .npmrc; those now take a route (see
 * `analyzerRouteFor`).
 *
 * It has a second cause: an analyzer that throws leaves the row at its starting
 * value, because the bridge records coverage only after the analyzers return. So
 * an artifact that is not `package-lock.json` reported `not_routed` means a
 * throw discarded its findings.
 */
export type AnalyzerRoute = 'agent' | 'source_code' | 'non_agent' | 'not_routed';

/**
 * The families each route INVOKES. Mirrors, one for one, the `findings.push`
 * sequences in `runAllAnalyzers`, `runCodeAnalyzers` and
 * `runNonAgentAnalyzers`, with one exception: the single check the non-agent
 * route runs out of the capability family is not a family, and is recorded in
 * `ROUTE_SINGLE_CHECKS` below instead. Invocation is not examination — see
 * `familyExaminesArtifact`.
 */
const ROUTE_FAMILIES: Record<AnalyzerRoute, readonly AnalyzerFamily[]> = {
  agent: ANALYZER_FAMILIES,
  source_code: ['credentials', 'code'],
  non_agent: ['credentials', 'code', 'stego'],
  not_routed: [],
};

/**
 * The checks a route runs ON THEIR OWN, out of a family it does not invoke.
 *
 * The non-agent route runs the capability family's injection surface check
 * (AST-INJECT-001) and none of the family's other checks. Listing
 * `capabilities` in `ROUTE_FAMILIES.non_agent` would claim the whole family
 * examined the artifact, which it did not: undeclared capabilities,
 * exfiltration, credential harvesting, persistence and the rest never look at
 * it. Leaving the check out altogether would claim less than what ran. So the
 * record carries it by check ID, beside the families and never counted among
 * them.
 */
const ROUTE_SINGLE_CHECKS: Record<AnalyzerRoute, readonly string[]> = {
  agent: [],
  source_code: [],
  non_agent: ['AST-INJECT-001'],
  not_routed: [],
};

/**
 * The check IDs a route runs on their own, out of a family the route does not
 * invoke. They have no gate of their own, so on their route they always
 * examine the artifact. Empty for every route but `non_agent`.
 */
export function analyzerSingleChecksRun(route: AnalyzerRoute): string[] {
  return [...ROUTE_SINGLE_CHECKS[route]];
}

/**
 * The families a route invokes at all, regardless of whether their own gate
 * then lets them look.
 *
 * Exported so the difference between the two reasons a family can be blind is
 * testable: the route never called it, or it was called and returned
 * immediately. Those need different evidence — the first is only observable
 * end-to-end (the finding never reaches the scan), the second by calling the
 * analyzer directly.
 */
export function analyzerFamiliesInvoked(route: AnalyzerRoute): readonly AnalyzerFamily[] {
  return ROUTE_FAMILIES[route];
}

/**
 * SDKs and libraries are not agents: the tree-level half of the sdk/library
 * gate. On its own it says nothing about a file; `nonAgentGateApplies` is
 * the predicate the analyzers and the coverage measurement read.
 */
export function isNonAgentProjectType(projectType?: ProjectType): boolean {
  return projectType === 'sdk' || projectType === 'library';
}

/**
 * The agent artifact kinds: what `analyzerRouteFor` sends down the agent route,
 * and the kinds the parser can name from a file's path alone (`SKILL.md` /
 * `*.skill.md`, `mcp.json` / `.mcp.json` / `mcpServers.json`, `SOUL.md`,
 * `agent.json`, `agent-config*` / `*.agent.*`). One set for both readers so
 * the route and the gate cannot disagree about what an agent artifact is.
 * `system_prompt` is not here on purpose: an actual system prompt file routes
 * as an agent below, but its path test is a loose substring match and
 * `CLAUDE.md` classifies as one, so it keeps the tree-level gate.
 */
const AGENT_ARTIFACT_TYPES: ReadonlySet<ArtifactType> = new Set<ArtifactType>([
  'skill',
  'mcp_config',
  'soul',
  'agent_config',
  'a2a_card',
]);

/**
 * Does the sdk/library gate silence the agent families for THIS artifact?
 *
 * The gate exists because a library's `README.md` or `index.ts` is not an
 * agent, and running the governance, scope and prompt families over it is
 * noise. It was keyed on the tree's project type alone, which also silenced
 * a `SKILL.md` under `.claude/skills/` in a package.json root: the compiler
 * routed the file as an agent artifact while the root type `library` muted
 * the analyzers, and a CRITICAL prompt injection in it went unreported by
 * `secure` and, from #740, by `check <dir>` (#740, ledger 2026-09-16).
 *
 * The boundary: a kind the parser named from the PATH is an agent artifact
 * wherever it sits, so the gate does not apply; a kind inferred from CONTENT
 * (a `capabilities:` block in a stray `.md`, an `mcpServers` key in an unnamed
 * JSON file) keeps the gate, because that inference is what the sdk/library
 * false-positive class came from.
 *
 * This is the single definition: `analyzeGovernance`, `analyzeScope`,
 * `analyzePrompt` and `analyzeCapabilities` (checks 2, 4 and 10) all call it, and
 * so does `familyExaminesArtifact`, so the disclosure cannot claim a family
 * ran that the analyzer declined to run, or vice versa.
 */
export function nonAgentGateApplies(
  ast: Pick<SecurityAST, 'artifactType' | 'classifiedBy'>,
  projectType?: ProjectType,
): boolean {
  if (!isNonAgentProjectType(projectType)) return false;
  return !(ast.classifiedBy === 'path' && AGENT_ARTIFACT_TYPES.has(ast.artifactType));
}

/**
 * The lower-cased last segment of a path, split on BOTH separators so that a
 * Windows path (`docs\README.md`) names the same file as its POSIX spelling.
 */
export function lowerBasename(filePath: string): string {
  const segments = filePath.split(/[\\/]/);
  return (segments[segments.length - 1] ?? '').toLowerCase();
}

/**
 * The documentation basenames (#1027): exactly one of six names, optionally
 * with a document extension. End-anchored on purpose. The skip this replaced
 * tested the same six words as a PREFIX, so `history.ts`, `authors.py`,
 * `license-check.js` and `changelog.config.js` reached no analyzer at all.
 */
const DOCUMENT_BASENAME_RE =
  /^(readme|changelog|license|contributing|history|authors)(\.(md|markdown|txt|rst|adoc))?$/;

/**
 * Is this path a documentation file in the #1027 sense? The bridge applies the
 * vendor tier to these files' credential findings (`document-vendor-tier.ts`),
 * so the credential family examines them at that tier, not in full.
 */
export function isDocumentBasename(filePath: string): boolean {
  return DOCUMENT_BASENAME_RE.test(lowerBasename(filePath));
}

/**
 * Package metadata analyzed on the non-agent route (#1027). It used to be
 * skipped outright because a URL in `package.json` is not exfiltration; the
 * non-agent route keeps that reason (no capability, governance, scope or prompt
 * family) and still lets the credential family see a token in `scripts`.
 */
const NON_AGENT_METADATA_BASENAMES: ReadonlySet<string> = new Set(['package.json', 'tsconfig.json']);

/**
 * Which route `runNanoMindScan` sends an artifact down.
 *
 * THE definition, exported so the bridge and anything measuring the bridge read
 * the same one. A second copy drifts: an earlier version of the coverage test
 * recomputed this locally and omitted the dev-instruction-file branch, so it
 * believed `CLAUDE.md` took the agent route when the bridge sends it to
 * `non_agent` — a disagreement about six of the seven families.
 *
 * `filePath` is the path the bridge read. It defaults to the AST's own path,
 * but the compiler serves a cached AST to byte-identical files of the same
 * type, carrying the FIRST file's path, so the documentation and metadata rule
 * reads the path it is given. Read from the AST, a `package.json` and an
 * `mcp.json` with the same bytes (both `mcp_config`) would both take the route
 * of whichever compiled first.
 */
export function analyzerRouteFor(
  ast: SecurityAST,
  filePath: string = ast.artifactPath ?? '',
): AnalyzerRoute {
  const AGENT_TYPES = AGENT_ARTIFACT_TYPES;
  // Documents and package metadata are never agent artifacts, whatever their
  // content classified as: a `package.json` carrying `mcpServers` compiles as
  // `mcp_config`.
  if (isDocumentBasename(filePath) || NON_AGENT_METADATA_BASENAMES.has(lowerBasename(filePath))) {
    return 'non_agent';
  }
  // `system_prompt` is agent-like ONLY for an actual system prompt file, not a
  // developer instruction file (CLAUDE.md, .cursorrules, .clinerules,
  // .windsurfrules).
  const pathLower = (ast.artifactPath ?? '').toLowerCase();
  const isDevInstructionFile =
    ast.artifactType === 'system_prompt' &&
    (pathLower.includes(CLAUDE_INSTRUCTION_FILE.toLowerCase()) ||
      pathLower.includes(CURSOR_INSTRUCTION_FILE) ||
      pathLower.includes(CLINE_INSTRUCTION_FILE) ||
      pathLower.includes(WINDSURF_INSTRUCTION_FILE));
  if (AGENT_TYPES.has(ast.artifactType)) return 'agent';
  if (ast.artifactType === 'system_prompt' && !isDevInstructionFile) return 'agent';
  if (ast.artifactType === 'source_code') return 'source_code';
  return 'non_agent';
}

/**
 * Did this family actually examine the artifact, as opposed to being called and
 * returning immediately?
 *
 * The unit here is the FAMILY, and the question is whether the family inspected
 * the AST at all. Two things it deliberately does not claim:
 *
 * - **Check-level depth.** `analyzeCapabilities` runs three of its checks
 *   (unconstrained capabilities, injection surface, scope mismatch) only off
 *   `nonAgentGateApplies`, so on an sdk or library project it examines a
 *   content-inferred artifact with a narrower set than on an agent project. The family still
 *   looked, so it counts as examined; the static `Coverage` line is where
 *   check-level accounting lives, and reporting a family as blind because some
 *   of its checks were skipped would understate real coverage.
 * - **How much of the file the AST carried.** `analyzeSteganography` reads
 *   `ast.evidenceSpans` and `ast.declaredPurpose`, not the file body, so on a
 *   long document it inspects a fraction of the bytes. That is a pre-existing
 *   property of the compiler, not of this measurement, and it is not something
 *   the family-level unit can express.
 *
 * `credentials` and `stego` have no gate of their own, so on their route they
 * always examine. The other five are gated, each by exactly one predicate that
 * lives with the analyzer obeying it.
 */
function familyExaminesArtifact(
  family: AnalyzerFamily,
  ast: SecurityAST,
  projectType?: ProjectType,
): boolean {
  switch (family) {
    // `analyzeGovernance` / `analyzeScope` / `analyzePrompt`: early return
    // when the sdk/library gate applies to this artifact.
    case 'governance':
    case 'scope':
    case 'prompt':
      return !nonAgentGateApplies(ast, projectType);
    // `analyzeCode`'s three checks — command injection, unsafe
    // deserialization, path traversal — each early-return on the same gate, so
    // the family contributes nothing at all off it. This is why an `unknown`
    // artifact reaches 2 families and not the 3 its route invokes.
    case 'code':
      return isCodeArtifact(ast);
    // Runs on every route that invokes it. On an sdk or library project it runs
    // a narrower check set (see the note above), but it does inspect the AST, so
    // reporting it blind would understate coverage.
    case 'capabilities':
    case 'credentials':
    case 'stego':
      return true;
  }
}

/**
 * The families that examined this artifact: the ones its route invoked,
 * intersected with the ones whose own gate let them look.
 *
 * Returns names rather than a count so the `--json` consumer can see WHICH
 * families were blind, which is the actionable half — "2 of 7" tells a reader
 * that something was missed, "capability, governance, scope and prompt did not
 * run" tells them what.
 */
export function analyzerFamiliesExamined(
  route: AnalyzerRoute,
  ast: SecurityAST,
  projectType?: ProjectType,
): AnalyzerFamily[] {
  return ROUTE_FAMILIES[route].filter((family) =>
    familyExaminesArtifact(family, ast, projectType),
  );
}
