/**
 * NanoMind Scanner Bridge
 *
 * Integrates AST-based analyzers into the existing HMA scan flow.
 * Defense-in-depth: both static and AST checks run. NanoMind can
 * UPGRADE findings (add new, increase severity) but NEVER suppress
 * static findings.
 *
 * Flow:
 *   1. verifyAll() integrity check
 *   2. Discover security-relevant files in target directory
 *   3. Compile each file into a SecurityAST via SemanticCompiler
 *   4. Run ALL AST analyzers (capability, credential, governance, scope)
 *   5. Merge AST findings with static findings using defense-in-depth rules
 *   6. Return merged findings + integrity status
 */

// The TRACKED namespace, not `node:fs` (#499). At `--scan-depth quick` 55 of the
// 61 static checks are skipped and this module is the only reader of the target,
// so while these imports were raw an unreadable credential file left the
// assessment silently and `secure` scored the tree 98/100 at exit 0. Every read
// below is a read OF THE SCAN TARGET and therefore coverage evidence; HMA's own
// state (models, integrity manifest, LLM cache) is read elsewhere and stays raw.
import { fs as trackedFs } from '../hardening/tracked-fs';
import { noteReadFailure, noteDiscoveredUnopenable, noteListFailure, currentLedger } from '../hardening/coverage-ledger';
import { readStaysInsideTree } from '../hardening/contain';
import { ROOT_MCP_CONFIG_FILES } from '../hardening/root-mcp-config-files';
const { readFile, readdir, stat, open } = trackedFs;
// DELIBERATELY RAW, and the reason is not an oversight (#499).
//
// Two callers, and neither is a read of a discovered input:
//
//   1. `readArtifact` — the lazy re-read of a file the scan has ALREADY
//      discovered and already attempted, to recover a citation line for a
//      finding that carries none (#368).
//   2. the governance-file candidate loop — an existence probe over five
//      mutually exclusive spellings, where a miss is the ordinary case.
//
// Neither may record a lost input. See the comment at each site.
//
// `CoverageLedger.unreadableInputs` subtracts a recorded failure only when the
// SAME method later read that path successfully (`coverage-ledger.ts:643`), and
// reads made outside a `coverage.run()` frame are dropped as unattributable and
// can never populate that per-method set. So a tracked re-read that failed on a
// path some other check had read successfully would be a permanent,
// unsubtractable unread input — a false exit 2 over a file the scan did read,
// with a `chmod` remedy naming a file that is not the problem. A citation
// re-read may lose a line number; it may not invent a lost input.
import { readFileSync } from 'node:fs';
import { join, relative, extname, isAbsolute } from 'node:path';

import type { SecurityFinding, SecurityFindingDraft, Severity, ProjectType, NanoMindIntentSignal } from '../hardening/security-check.js';
import { emitFindingKnowing, type RedactedFinding } from '../hardening/finding-emit.js';
import type { SecurityAST, CompilationResult } from './types.js';
import type { ASTFinding } from './analyzers/capability-analyzer.js';
import type { IntegrityStatus } from './security/integrity-verifier.js';

import { SemanticCompiler, extractDeclaredConstraints } from './compiler/semantic-compiler.js';
import { classifyArtifactType, takesCardChecksByName } from './ingestion/artifact-parser.js';
import type { Constraint } from './types.js';
import { analyzeCapabilities, analyzeInjectionSurface, reportedCredentialValuesOf } from './analyzers/capability-analyzer.js';
import { analyzeCredentials } from './analyzers/credential-analyzer.js';
import { analyzeGovernance } from './analyzers/governance-analyzer.js';
import { analyzeScope } from './analyzers/scope-analyzer.js';
import { analyzePrompt } from './analyzers/prompt-analyzer.js';
import { analyzeCode } from './analyzers/code-analyzer.js';
import { analyzeSteganography } from './analyzers/stego-analyzer.js';
import {
  ANALYZER_FAMILY_COUNT,
  analyzerFamiliesExamined,
  familyCoverageShortfall,
  analyzerRouteFor,
  analyzerSingleChecksRun,
  isDocumentBasename,
  lowerBasename,
} from './analyzers/family-coverage.js';
import { applyDocumentVendorTier } from './document-vendor-tier.js';
import type { AnalyzerFamily, AnalyzerRoute } from './analyzers/family-coverage.js';
import { resolveFindingLine } from '../types/finding-location.js';
import { enrichFindings, scanEvasionFix } from './fix-generator.js';
import { enforceSeverityFloor, validateEnhancement } from './security/defense-in-depth.js';
import type { SeverityLevel } from './security/defense-in-depth.js';
import { verifyAll } from './security/integrity-verifier.js';
import { watchForModelFallback } from './inference/tme-classifier.js';
import { queueClassificationStat } from '../telemetry/nanomind-telemetry.js';
import { FIX_LINES } from '../hardening/fix-lines.js';
import { withAlsoReportedBy } from '../hardening/also-reported-by.js';
import { TriageModel, parseTriagePin, type TriageModelOptions, type TriageNote } from './inference/triage-model.js';

// ============================================================================
// Constants
// ============================================================================

/**
 * File extensions and names that are security-relevant and should be compiled
 * into SecurityASTs. Kept intentionally broad -- the compiler's artifact
 * classifier will set type to 'unknown' for non-matching content, and
 * analyzers simply produce no findings for unknowns.
 */
export const SECURITY_RELEVANT_EXTENSIONS = new Set([
  '.md', '.json', '.yaml', '.yml', '.toml',
  // #412 — `.mjs`/`.cjs` were missing, so `secure` did not read ES-module or
  // CommonJS JavaScript AT ALL. An identical credential scored 69/100 in
  // `config.js` and a clean 98/100 in `config.mjs`, at the repo root and nested
  // alike: an extension gate, not a directory one. `.mjs` is the standard
  // extension for Node tooling — build, release and verification scripts — which
  // is exactly where connection strings and tokens collect. One private repo in
  // this org had 26 tracked `.mjs` files, none of them scanned.
  //
  // The miss was worse than a gap, because the run still reported `61 of 61
  // check groups ran` and a confident score, so "clean" and "never opened" were
  // indistinguishable and a pre-push gate passed a file nothing had read.
  //
  // `.jsx`/`.tsx` are deliberately included with them: same language, same
  // credential risk, same omission waiting to be found.
  '.ts', '.js', '.mjs', '.cjs', '.tsx', '.jsx', '.py', '.go', '.rs',
  '.env', '.cfg', '.ini', '.conf',
]);

/** Files discovered by exact name. The root MCP config spellings come from
 *  the scanner's own list (#637), so `.mcp.json` is discovered as `mcp.json`
 *  is. Exported for the contract test. */
export const SECURITY_RELEVANT_NAMES: ReadonlySet<string> = new Set([
  '.env', '.cursorrules', '.clinerules', '.windsurfrules',
  ...ROOT_MCP_CONFIG_FILES, 'agent.json', 'SOUL.md', 'SKILL.md', 'CLAUDE.md',
]);

/**
 * Extensions the structural pipeline ignores but the analyst coverage sweep
 * should still read. Behavioral attack content ships in plain documents:
 * 3/86 DVAA scenarios (clipboard-prompt-injection, docker-provenance-disabled,
 * mcp-discovery-exposed) were silent misses solely because their content is
 * .html/.txt — coverageSweep.candidates was 0. These files are NEVER compiled
 * or structurally analyzed (widening the compile set would change the
 * structural FP/perf surface); they only become sweep candidates, so the
 * analyst decides what they mean.
 */
const SWEEP_ONLY_EXTENSIONS = new Set(['.html', '.txt']);

/**
 * Dot-directories the walk enters in SWEEP-ONLY mode. The walk skips dot
 * directories (except .claude), which made two whole attack surfaces
 * invisible to every layer: .github/workflows (supply-chain/provenance CI
 * config — DVAA docker-provenance-disabled) and .well-known (MCP discovery
 * manifests — DVAA mcp-discovery-exposed). Files under these trees become
 * coverage-sweep candidates only; the structural pipeline still never
 * compiles them, so its FP/perf surface stays untouched.
 */
const SWEEP_ONLY_DIRS = new Set(['.github', '.well-known']);

/** Artifact-type label for sweep-only candidates. Not a compiler-assigned
 *  type: these files are never compiled, so no classifier verdict exists for
 *  them at discovery time. Not in AGENT_ARTIFACT_TYPES, so they sort after
 *  agent artifacts in the sweep's priority order. */
export const SWEEP_ONLY_ARTIFACT_TYPE = 'document';

/** Maximum file size to compile (1 MB). Larger files are skipped. */
const MAX_FILE_SIZE = 1_048_576;

/** Maximum number of files to compile per scan to bound runtime. */
const MAX_FILES_PER_SCAN = 200;

// ============================================================================
// Public API
// ============================================================================

/** Compact summary of one compiled artifact, suitable for CLI rendering.
 *  Populated during the scanner-bridge compile loop so the display layer
 *  can describe what the project ACTUALLY CONTAINS (not just how many
 *  findings fired). Avoids shipping full ASTs through the public API. */
export interface ArtifactSummary {
  path: string;                      // relative path from scan root
  type: string;                      // artifactType (skill, mcp_config, soul, ...)
  /**
   * `unknown` when nothing classified the artifact (the compile result's
   * `inferenceUnavailable`) and no rule raised the intent: the `benign` every
   * artifact starts on is then not a verdict, and is not reported as one.
   */
  intent: 'benign' | 'suspicious' | 'malicious' | 'unknown';
  capabilityLabels: string[];        // human-readable, up to 4 (e.g. "fs-write", "shell-exec")
  constraintCount: number;           // # of declared constraints (0 = no governance)
  weakConstraintCount: number;       // # of constraints with bypassRisk > 0.5
}

/** One artifact eligible for the analyst coverage sweep (Phase A P1).
 *  Collected for EVERY compiled file (agent artifacts, source code, docs) —
 *  behavioral attacks hide in all three — so the sweep layer, not discovery,
 *  decides what the analyst reads. Also collected for sweep-only files
 *  (SWEEP_ONLY_EXTENSIONS) that the structural pipeline never compiles. */
export interface CoverageCandidate {
  /** Relative path from scan root (matches SecurityFinding.file). */
  path: string;
  /** Compiler-assigned artifact type (skill, mcp_config, soul, source_code,
   *  ...), or SWEEP_ONLY_ARTIFACT_TYPE for uncompiled sweep-only files. */
  artifactType: string;
  /**
   * #520 — whether this run has already read the file. `compiled` candidates
   * are pushed only after the compile loop's tracked read resolved, so the
   * sweep's read of them is a RE-read and must stay off the coverage ledger
   * (`rereadArtifact`). `sweep-only` candidates were never opened before the
   * sweep, so the sweep's read IS the discovery read and stays tracked.
   */
  provenance: 'compiled' | 'sweep-only';
  /**
   * #1283 — set on a file that takes the A2A card's checks by its name
   * (`my-agent.json`). `artifactType` above is the kind of its content, which
   * is what an escalation says of it. The sweep places the file as it places
   * a card: `artifactType` here decides its group, and `findings`, when the
   * checks of the file's own kind added a finding, are the file's merged
   * findings from the card's checks alone, which decide whether a finding
   * already covers the file in place of the scan's findings on it.
   */
  sweptAs?: { artifactType: string; findings?: SecurityFindingDraft[] };
}

/**
 * One distinct analyzer-family coverage class in the compiled set (#456).
 *
 * Grouped rather than per-artifact because within a single run the examined set
 * is a function of (route, artifactType) and the project type is fixed, so a
 * 200-file scan collapses to a handful of classes. Emitting 200 identical rows
 * would bury the one fact a reader needs: which shapes were only partly read.
 */
export interface SemanticFamilyCoverageGroup {
  artifactType: string;
  /**
   * The orchestration route these artifacts took. Carried because it separates
   * the two reasons a family is blind — the route never invoked it, or it was
   * invoked and its own gate stopped it — which a consumer cannot otherwise
   * distinguish. `not_routed` means the artifact compiled and then left the loop
   * before any analyzer returned — either it is a `package-lock.json`, which the
   * bridge leaves out of the analyzers, or an analyzer threw and its findings
   * were discarded. Any other file reported `not_routed` is the second case.
   */
  route: AnalyzerRoute;
  /** The families that examined every artifact in this class. */
  familiesExamined: AnalyzerFamily[];
  /**
   * Check IDs that examined every artifact in this class on their own, out of
   * a family that is NOT in `familiesExamined`. The non-agent route runs the
   * capability family's injection surface check (`AST-INJECT-001`) and nothing
   * else of that family, so the family stays out of `familiesExamined` and the
   * one check is named here. Absent when the route runs no such check.
   */
  singleChecksExamined?: string[];
  /** How many compiled artifacts fell into this class. */
  artifacts: number;
  /** Up to three paths, so the reader can go and look. */
  examplePaths: string[];
  /**
   * The shortfall in words, on the analyzer-family line's terms
   * (`familyCoverageShortfall`, #589). `familiesExamined` alone listed
   * `credentials` as though the credentials had been checked in full; this
   * names which families did not run and, when `credentials` is listed, that
   * it is the semantic credential family only.
   */
  shortfall: string;
}

/**
 * How much of the semantic analyzer suite actually reached the compiled set.
 *
 * `compiledArtifacts` is a compile count; this is the examination count beside
 * it. They differ on every non-agent artifact, and the Surfaces line used to
 * print only the first while reading as the second.
 */
export interface SemanticFamilyCoverage {
  /** The denominator: families `runAllAnalyzers` runs. 7. */
  totalFamilies: number;
  /** Compiled artifacts accounted for here. Invariant: === compiledArtifacts. */
  artifactsCompiled: number;
  /** Artifacts examined by all `totalFamilies` families. */
  fullyExamined: number;
  /** Coverage classes short of the full suite, densest first. */
  partial: SemanticFamilyCoverageGroup[];
}

/**
 * What the compile loop saw of the intent reader and the rules pulling in
 * different directions, as counts. No path and no content: the per-artifact
 * detail stays where it already is, on the findings and the `Artifacts` line.
 */
export interface ModelRuleSignals {
  /** Verdict downgrades the compile results of this run recorded as granted. */
  downgradesGranted: number;
  /** Verdict downgrades refused because a rule finding sat underneath them. */
  downgradesRefused: number;
  /**
   * The version of what read the intent: the classifier's when it read at
   * least one artifact, else the fallback's. Null when nothing compiled, and
   * when nothing classified any compiled artifact (`intentUnclassified`).
   */
  modelVersion: string | null;
}

export interface NanoMindScanResult {
  mergedFindings: SecurityFindingDraft[];
  astFindings: ASTFinding[];
  integrityStatus: IntegrityStatus;
  compiledArtifacts: number;
  artifactSummaries: ArtifactSummary[];
  /**
   * False when NanoMind was not asked to read (integrity not clean), and when
   * it was asked and read nothing: every answer it gave was that inference
   * was unavailable. `check --json` prints this as `nanomindUsed`.
   */
  nanomindAvailable: boolean;
  /**
   * Compiled artifacts whose intent nothing classified: no classifier model
   * or tokenizer could be loaded and the daemon gave no answer (the compile
   * result's `inferenceUnavailable`). Their summaries carry no `benign`
   * verdict, no finding on them carries a `nanomindIntent`, and no
   * classification is queued for them.
   */
  intentUnclassified: number;
  /** Every compiled artifact, for the --nanomind analyst coverage sweep. */
  coverageCandidates: CoverageCandidate[];
  /**
   * #456 — which analyzer families examined the compiled set. Disclosure only:
   * no finding, no severity and no score depends on it.
   */
  semanticFamilyCoverage: SemanticFamilyCoverage;
  /**
   * The downgrade counts and the reader's version, for the local `--json`
   * block. Disclosure only: no finding, severity, score or exit code reads it.
   */
  modelRuleSignals: ModelRuleSignals;
  /**
   * True when the compile set hit `MAX_FILES_PER_SCAN` (200), so the semantic
   * layer saw the first 200 files in walk order and nothing after them.
   *
   * The display layer prints `compiledArtifacts` as "N files analyzed". On a
   * tree larger than the cap that N IS the cap, and printing it unqualified is
   * what let a 529-file repo report "200 files analyzed" beside "(all clear)".
   */
  compileSetTruncated: boolean;
  /**
   * #520 — the off-ledger, site-confined re-read of a file this run already
   * read (`readArtifact` below). The coverage sweep reads `compiled`
   * candidates through it: a tracked re-read that failed would record an
   * unread input no later read can subtract. Absent when nothing was compiled.
   */
  rereadArtifact?: (file: string) => string | undefined;
}

/**
 * The version reported for an artifact the classifier did not read, the one
 * the compiler gives its own fallback. The compiler stamps the classifier's
 * version on a verdict vocabulary scoring gave (no runtime to load, no model),
 * and the AST is signed over that field, so the report corrects it here and
 * leaves the AST as signed.
 */
const FALLBACK_READER_VERSION = 'heuristic-v1';

/**
 * Run the NanoMind AST-based scan and merge results with existing static
 * findings. This is the main entry point called from the scanner flow.
 *
 * Defense-in-depth rules:
 *   - AST findings ADD to the list (never remove static findings)
 *   - If AST and static both flag the same issue, use the higher severity
 *   - If AST says benign but static flags it, static wins (suppression blocked)
 */
export async function runNanoMindScan(
  targetDir: string,
  existingFindings: SecurityFindingDraft[],
  projectType?: ProjectType,
): Promise<NanoMindScanResult> {
  // Step 1: Integrity check before anything else
  const integrity = verifyAll();

  // If quarantined, return existing findings untouched with status
  if (integrity.status === 'QUARANTINE') {
    return {
      mergedFindings: [...existingFindings],
      astFindings: [],
      integrityStatus: 'QUARANTINE',
      compiledArtifacts: 0,
      artifactSummaries: [],
      nanomindAvailable: false,
      intentUnclassified: 0,
      coverageCandidates: [],
      semanticFamilyCoverage: emptyFamilyCoverage(),
      modelRuleSignals: { downgradesGranted: 0, downgradesRefused: 0, modelVersion: null },
      compileSetTruncated: false,
    };
  }

  // Step 2: Initialize compiler (heuristic-only if degraded)
  const useNanoMind = integrity.status === 'CLEAN';
  const compiler = new SemanticCompiler({ useNanoMind });

  // Step 3: Discover security-relevant files. Sweep-only documents (.html/.txt)
  // come back separately: they skip the structural pipeline entirely and are
  // appended to coverageCandidates after the compile loop (Step 4b).
  const { compileFiles: files, sweepOnlyFiles, truncated: compileSetTruncated } =
    await discoverFiles(targetDir);

  // Step 3b: Load project-level constraints from SOUL.md / CLAUDE.md / .opena2a/policy.*
  // When a governance file exists in the project root, its constraints cover every sibling
  // artifact (mcp.json, skills, etc.). We extract them once and pass them to the governance
  // analyzer so that a harden-soul → scan round-trip shows measurable improvement.
  const governanceFileCandidates = [
    join(targetDir, 'SOUL.md'),
    join(targetDir, 'CLAUDE.md'),
    join(targetDir, '.opena2a', 'policy.yml'),
    join(targetDir, '.opena2a', 'policy.yaml'),
    join(targetDir, '.opena2a', 'policy.json'),
  ];
  let projectConstraints: Constraint[] = [];
  for (const candidate of governanceFileCandidates) {
    try {
      // RAW read, deliberately, and this one is load-bearing (#499).
      //
      // This loop is an existence PROBE, not a read of a discovered input: five
      // mutually exclusive spellings of one optional file, `break` on the first
      // hit, and a miss is the ordinary case. Routing it through the tracked
      // namespace put every miss on the coverage failure channel. `ENOENT` is
      // filtered, so an absent `.opena2a/` stayed quiet — but a `.opena2a/`
      // directory that cannot be traversed yields `EACCES` for all three policy
      // spellings, and the scan then reported three unreadable inputs naming
      // `policy.yml`, `policy.yaml` and `policy.json`, none of which exist. A
      // clean tree went from `100/100 exit 0` to `85/100 exit 2` over three
      // fabricated findings whose `chmod` remedy names a file that is not there.
      //
      // `tracked-fs` exempts `stat`/`access` for exactly this reason, in exactly
      // these words: an existence probe's rejection is the normal case rather
      // than a lost input, and counting it "would count one obstruction twice,
      // in two units". The real obstruction — the unreadable directory — is
      // already reported once by the static walker.
      //
      // Staying raw means staying outside the tracked namespace's out-of-tree
      // guard, so the confinement is applied here, at the site: a policy file
      // that is a link out of the tree is not read, and the withhold lands on
      // the same ledger channel the namespace reports to.
      const stays = readStaysInsideTree(candidate, targetDir);
      if (!stays.ok) {
        currentLedger()?.noteWithheldLink(relative(targetDir, candidate), stays.resolved, 'readFileSync');
        continue;
      }
      const govContent = readFileSync(candidate, 'utf-8');
      projectConstraints = extractDeclaredConstraints(govContent);
      break; // Use the first governance file found
    } catch {
      // File not found — try next candidate
    }
  }

  // Step 4: Compile each file and run analyzers
  const allASTFindings: ASTFinding[] = [];
  // The values the credential findings of this scan report, as written in the
  // artifacts. Read off each artifact's findings as they are kept, before the
  // rollup, so a value whose finding is folded into a representative is still
  // here. The merge removes each of them from every finding it returns.
  const reportedCredentialValues = new Set<string>();
  const artifactSummaries: ArtifactSummary[] = [];
  const coverageCandidates: CoverageCandidate[] = [];
  // #1283 — for each file that takes the card's checks by its name and to
  // which the checks of its own kind added a finding: its candidate, with the
  // card's findings alone. Read after the merge (Step 6b).
  const cardFindingsByCandidate = new Map<CoverageCandidate, ASTFinding[]>();
  // Advisory per-artifact NanoMind intent, keyed by relative path. Populated
  // only when the non-generative classifier (not the heuristic fallback)
  // classified the artifact, so the signal honestly means "the model said X".
  const intentByPath = new Map<string, NanoMindIntentSignal>();
  // #456 — one row per COMPILED artifact, so the disclosure's denominator is
  // the same number the Surfaces line prints. Each row starts at the honest
  // worst case (`not_routed`, no family examined it) and is upgraded only once
  // the analyzers RETURN. A file that compiles and then leaves the loop early —
  // `package-lock.json`, or a throw from an analyzer — keeps the starting row
  // rather than silently vanishing from the ledger while still counting toward
  // `compiledArtifacts`.
  const familyCoverageRows: Array<{
    path: string;
    artifactType: string;
    route: AnalyzerRoute;
    familiesExamined: AnalyzerFamily[];
    singleChecksExamined: string[];
  }> = [];
  let compiledCount = 0;
  let nanomindUsedAtLeastOnce = false;
  // Artifacts nothing classified: the classifier had no model and no tokenizer
  // and the daemon gave no answer. Their AST holds the `benign` at 0.5 every
  // artifact starts on, which is not a verdict, so nothing below reports it
  // as one.
  let intentUnclassified = 0;
  // The compile result records each verdict downgrade it granted and each one
  // it refused. They are counted here, where the result is consumed, and kept
  // as counts only.
  let downgradesGranted = 0;
  let downgradesRefused = 0;
  let classifierVersion: string | null = null;
  let fallbackVersion: string | null = null;
  // The ASTs whose verdict the classifier did not give, although the compiler
  // stamped its version on them. Kept for the whole scan because the compiler
  // serves a byte-identical file the same AST again.
  const readWithoutClassifier = new WeakSet<SecurityAST>();

  for (const filePath of files) {
    try {
      const content = await readFile(filePath, 'utf-8');
      const relativePath = relative(targetDir, filePath);

      // #1283 — a file whose name ends in `agent.json` and is longer than it
      // has the kind of its content. The A2A card's checks run over it as they
      // do over `agent.json`, on a compilation as a card named by its path, and
      // the checks of its own kind run beside them (`findingsOfOwnKind`). The
      // card compilation leads this iteration; the kind is what the summary,
      // the sweep candidate, the telemetry and the coverage row say of the file.
      // The sweep still places the file as a card (`sweptAs`), and its findings
      // still carry the classifier's intent.
      const cardByName = takesCardChecksByName(content, relativePath);
      const { value: compiled, fellBack } = await watchForModelFallback(() =>
        cardByName ? compiler.compile(content, relativePath, CARD_NAMED_BY_PATH) : compiler.compile(content, relativePath));
      if (fellBack) readWithoutClassifier.add(compiled.ast);
      const classifierRead = compiled.nanomindUsed && !fellBack;
      const unclassified = compiled.inferenceUnavailable === true;
      if (unclassified) intentUnclassified++;
      const readerVersion = readWithoutClassifier.has(compiled.ast) ? FALLBACK_READER_VERSION : compiled.ast.modelVersion;
      const result = attributedTo(compiled, relativePath);
      const kind = cardByName ? classifyArtifactType(content, relativePath) : result.ast.artifactType;
      compiledCount++;
      const coverageCandidate: CoverageCandidate = {
        path: relativePath,
        artifactType: kind,
        provenance: 'compiled',
        ...(cardByName ? { sweptAs: { artifactType: result.ast.artifactType } } : {}),
      };
      coverageCandidates.push(coverageCandidate);
      const familyCoverage = {
        path: relativePath,
        artifactType: kind,
        route: 'not_routed' as AnalyzerRoute,
        familiesExamined: [] as AnalyzerFamily[],
        singleChecksExamined: [] as string[],
      };
      familyCoverageRows.push(familyCoverage);

      if (result.nanomindUsed) {
        nanomindUsedAtLeastOnce = true;
      }
      downgradesGranted += result.verdictAdjustments?.length ?? 0;
      downgradesRefused += result.refusedAdjustments?.length ?? 0;
      // Nothing read the intent of an unclassified artifact, so it names no
      // reader's version.
      if (classifierRead) classifierVersion ??= readerVersion;
      else if (!unclassified) fallbackVersion ??= readerVersion;

      // Queue classification telemetry (opt-in via contribute.enabled). An
      // artifact nothing classified has no classification and no confidence
      // to queue.
      if (!unclassified) {
        queueClassificationStat(
          kind,
          content,
          result.ast.intentClassification,
          result.ast.intentConfidence,
          readerVersion,
        );
      }

      // Capture a compact summary for the CLI Observations block. Only
      // security-relevant artifact types — skipping source_code / unknown /
      // env_file avoids pollution from ordinary files that the compiler
      // fingerprints but the user doesn't want enumerated.
      const isAgentArtifact = ['skill', 'mcp_config', 'soul', 'system_prompt', 'agent_config', 'a2a_card'].includes(kind);
      if (isAgentArtifact) {
        artifactSummaries.push(buildArtifactSummary(result.ast, relativePath, unclassified));
      }
      if (isAgentArtifact || cardByName) {
        // Capture the advisory NanoMind intent for this artifact so every
        // finding on it carries the classifier's read (trust score / ARIA /
        // ATM signal). The gate lives in intentSignalFromCompilation: a
        // heuristic-fallback label is not a model verdict and must not
        // masquerade as one, and neither is a vocabulary score.
        const intent = intentSignalFromCompilation({ ...result, nanomindUsed: classifierRead });
        if (intent) intentByPath.set(relativePath, intent);
      }

      // `package-lock.json` is the one file left out of the analyzers (#1027):
      // its `"integrity": "sha512-..."` values read as credential format.
      if (lowerBasename(filePath) === 'package-lock.json') {
        continue;
      }

      // Select analyzers based on artifact type:
      // - Agent artifacts (soul, system_prompt, skill, agent_config, a2a_card, mcp_config):
      //   ALL analyzers — governance, prompt, scope, capability checks are relevant
      // - Source code: credential + code analysis only (no governance/scope/exfil)
      // - Everything else (docs, unknown, env_file, credential_file, ide configs),
      //   and package.json, tsconfig.json and the six document names whatever
      //   they classified as: credential + code + stego only —
      //   governance/prompt/scope/capability are FPs, except the capability
      //   family's injection surface check (AST-INJECT-001), which runs alone
      const verifier = (ast: SecurityAST) => compiler.verifyAST(ast);
      // #456 — one definition of the routing decision, shared with the coverage
      // measurement so the disclosure cannot describe a different route than the
      // one taken. It also carries the dev-instruction-file rule: CLAUDE.md and
      // .cursorrules classify `system_prompt` but are NOT agent artifacts.
      // The path passed is the one read here. A cache hit carries the path of
      // the first byte-identical file compiled, which `attributedTo` replaced.
      const route = analyzerRouteFor(result.ast, relativePath);
      const isAgent = route === 'agent';
      const isSourceCode = route === 'source_code';
      // Pass project constraints to agent analyzers — but not for soul artifacts themselves
      // (they carry their own constraints) and not when the artifact IS the governance file.
      const isSoulArtifact = result.ast.artifactType === 'soul';
      const extraConstraints = (isAgent && !isSoulArtifact && projectConstraints.length > 0)
        ? projectConstraints
        : undefined;
      const cardOrKindFindings = isAgent
        ? runAllAnalyzers(result.ast, verifier, projectType, extraConstraints, content)
        : isSourceCode
          ? runCodeAnalyzers(result.ast, verifier, content)
          : runNonAgentAnalyzers(result.ast, verifier, content);
      // The card's findings are complete before the kind's checks start, and a
      // throw from the kind's compilation or checks leaves them as they are.
      const routedFindings = cardByName
        ? withFindingsOfOwnKind(
            cardOrKindFindings,
            await findingsOfOwnKind(compiler, content, relativePath, projectType, projectConstraints),
          )
        : cardOrKindFindings;
      if (routedFindings.length > cardOrKindFindings.length) {
        cardFindingsByCandidate.set(coverageCandidate, cardOrKindFindings);
      }
      // The six document names report credentials at the vendor tier only
      // (#1027, `document-vendor-tier.ts`): not full credential coverage.
      const findings = isDocumentBasename(relativePath)
        ? applyDocumentVendorTier(routedFindings, content)
        : routedFindings;
      allASTFindings.push(...findings);
      for (const finding of findings) {
        if (finding.passed) continue;
        for (const value of reportedCredentialValuesOf(finding)) reportedCredentialValues.add(value);
      }
      // #456 — recorded only AFTER the analyzers returned. Assigning before the
      // call would let a throw inside an analyzer discard every finding for this
      // artifact while the ledger still claimed its families examined it:
      // `assertASTIntegrity` throws `SecurityError` on a tamper-failed AST, and
      // `enrichFindings` runs in the same `try`, so the `catch` below is not
      // decorative. Invocation is not examination either: this route invokes
      // `analyzeCode` for every non-agent artifact, and off `isCodeArtifact` all
      // three of its checks return immediately, which is why an `unknown`
      // document reaches two families and not the three its route names.
      familyCoverage.route = route;
      familyCoverage.familiesExamined = analyzerFamiliesExamined(
        route,
        result.ast,
        projectType,
      );
      // A check the route ran out of a family it does not invoke is recorded
      // by its ID, never as its family: the non-agent route runs one check of
      // the capability family, not the family.
      familyCoverage.singleChecksExamined = analyzerSingleChecksRun(route);
    } catch {
      // Skip files that fail to read or compile -- do not block the scan
      continue;
    }
  }

  // Step 4b: Sweep-only documents become coverage candidates without ever
  // touching the compiler or analyzers — compiledArtifacts, artifactSummaries,
  // findings, and telemetry are all unaffected by their presence. The sweep
  // itself reads their content at sweep time and the analyst judges it.
  for (const filePath of sweepOnlyFiles) {
    coverageCandidates.push({
      path: relative(targetDir, filePath),
      artifactType: SWEEP_ONLY_ARTIFACT_TYPE,
      provenance: 'sweep-only',
    });
  }

  // Step 5: Deduplicate AST findings (group by checkId, keep representative)
  const dedupedASTFindings = deduplicateFindings(allASTFindings);

  // Step 6: Merge using defense-in-depth rules.
  //
  // #368 — the conversion boundary gets a way back to the artifact's bytes so
  // an AST finding that carries a verbatim trigger but no line can still be
  // located. Read lazily and only for unlocated findings: holding every
  // scanned file's content for the whole scan would trade a citation for a
  // memory regression proportional to the tree.
  const readArtifact = (file: string): string | undefined => {
    // Site-confined for the reason `readArtifactForCitation` gives in
    // `scanner.ts`: a re-read by name must not quote out-of-tree bytes.
    const filePath = isAbsolute(file) ? file : join(targetDir, file);
    const stays = readStaysInsideTree(filePath, targetDir);
    if (!stays.ok) {
      currentLedger()?.noteWithheldLink(relative(targetDir, filePath), stays.resolved, 'readFileSync');
      return undefined;
    }
    try {
      return readFileSync(filePath, 'utf-8');
    } catch {
      return undefined;
    }
  };
  const mergedFindings = mergeFindings(
    existingFindings,
    dedupedASTFindings,
    readArtifact,
    [...reportedCredentialValues],
  );

  // Step 6b (#1283): a finding that only the checks of a file's own kind
  // raised does not decide whether the sweep reads the file. For each such
  // file the candidate carries the findings this merge gives it from the
  // card's checks alone; a finding names its file, and the rollup and the
  // merge both key on the file, so the file's own findings are all it takes.
  for (const [candidate, cardFindings] of cardFindingsByCandidate) {
    if (!candidate.sweptAs) continue;
    candidate.sweptAs.findings = mergeFindings(
      existingFindings.filter(f => f.file === candidate.path),
      deduplicateFindings(cardFindings),
      readArtifact,
      [...reportedCredentialValues],
    ).filter(f => f.file === candidate.path);
  }

  // Step 7: Attach the advisory NanoMind intent to every finding whose artifact
  // the classifier read.
  const annotatedFindings = annotateFindingsWithIntent(mergedFindings, intentByPath);

  return {
    mergedFindings: annotatedFindings,
    astFindings: allASTFindings,
    integrityStatus: integrity.status,
    compiledArtifacts: compiledCount,
    artifactSummaries,
    // Asked to read is not the same as having read: when every answer was
    // that inference was unavailable, NanoMind was not used.
    nanomindAvailable: nanomindUsedAtLeastOnce || (useNanoMind && intentUnclassified === 0),
    intentUnclassified,
    coverageCandidates,
    semanticFamilyCoverage: rollUpFamilyCoverage(familyCoverageRows),
    modelRuleSignals: {
      downgradesGranted,
      downgradesRefused,
      modelVersion: classifierVersion ?? fallbackVersion,
    },
    compileSetTruncated,
    rereadArtifact: readArtifact,
  };
}

/** How the scan compiles a file that takes the A2A card's checks by its name (#1283). */
const CARD_NAMED_BY_PATH = { type: 'a2a_card', classifiedBy: 'path' } as const;

/**
 * The findings of the checks of a file's own kind, for a file that also takes
 * the A2A card's checks by its name (#1283).
 *
 * The file is compiled as the parser reads it and sent down the route of that
 * kind. A throw from the compilation or from a check returns no finding: the
 * caller holds the card's findings already and reports them as they are.
 */
async function findingsOfOwnKind(
  compiler: SemanticCompiler,
  content: string,
  relativePath: string,
  projectType: ProjectType | undefined,
  projectConstraints: Constraint[],
): Promise<ASTFinding[]> {
  try {
    const { ast } = attributedTo(await compiler.compile(content, relativePath), relativePath);
    const verifier = (compiled: SecurityAST) => compiler.verifyAST(compiled);
    const route = analyzerRouteFor(ast, relativePath);
    if (route === 'source_code') return runCodeAnalyzers(ast, verifier, content);
    if (route !== 'agent') return runNonAgentAnalyzers(ast, verifier, content);
    const extraConstraints = ast.artifactType !== 'soul' && projectConstraints.length > 0
      ? projectConstraints
      : undefined;
    return runAllAnalyzers(ast, verifier, projectType, extraConstraints, content);
  } catch {
    return [];
  }
}

/**
 * The card's findings, each one kept, with the findings of the file's own
 * kind added where they say more. The unit is the rollup's own group (the
 * check, and for a hardcoded credential its line): a finding of the kind is
 * added when it is the most severe of its group across both sets, so the
 * rollup reports each group at the highest severity either set gave it.
 */
function withFindingsOfOwnKind(card: ASTFinding[], ownKind: ASTFinding[]): ASTFinding[] {
  const rank = (f: ASTFinding): number => SEVERITY_RANK[normalizeSeverity(f.severity)] ?? 0;
  const group = (f: ASTFinding): string => `${f.checkId}${rollupSuffix(f)}`;
  const held = new Map<string, number>();
  for (const f of card) {
    if (!f.passed) held.set(group(f), Math.max(held.get(group(f)) ?? -1, rank(f)));
  }
  return [...card, ...ownKind.filter((f) => !f.passed && rank(f) > (held.get(group(f)) ?? -1))];
}

/**
 * Collapse the per-artifact family rows into the coverage classes the CLI and
 * `--json` report (#456).
 *
 * Deliberately reports the SHORTFALL, never a percentage: "2 of 7 analyzer
 * families" is checkable against the analyzers, whereas "29% semantic coverage"
 * invites the reader to treat an unexamined artifact as mostly examined.
 */
export function rollUpFamilyCoverage(
  rows: Array<{
    path: string;
    artifactType: string;
    route: AnalyzerRoute;
    familiesExamined: AnalyzerFamily[];
    singleChecksExamined?: string[];
  }>,
): SemanticFamilyCoverage {
  const groups = new Map<string, SemanticFamilyCoverageGroup>();
  let fullyExamined = 0;

  for (const row of rows) {
    // The DISTINCT set, not the length: `['stego'] x 7` is not full coverage.
    // Unreachable from the bridge (`ROUTE_FAMILIES` is duplicate-free and
    // `filter` preserves that), but this function is exported, so an embedder
    // can reach it and a false full-coverage claim is the one claim here that
    // silences the disclosure entirely.
    if (new Set(row.familiesExamined).size >= ANALYZER_FAMILY_COUNT) {
      fullyExamined++;
      continue;
    }
    // Key on the type AND the exact family set: two `unknown` files can differ
    // when one of them is a `package-lock.json` the bridge routed past.
    // The single checks join the key: a row that left the loop before its
    // route's check ran must not be merged into a class that claims the check.
    const singleChecks = [...(row.singleChecksExamined ?? [])].sort();
    const key = `${row.artifactType}|${row.route}|${[...row.familiesExamined].sort().join(',')}|${singleChecks.join(',')}`;
    const existing = groups.get(key);
    if (existing) {
      existing.artifacts++;
      if (existing.examplePaths.length < 3) existing.examplePaths.push(row.path);
      continue;
    }
    groups.set(key, {
      artifactType: row.artifactType,
      route: row.route,
      familiesExamined: [...row.familiesExamined],
      ...(singleChecks.length > 0 ? { singleChecksExamined: singleChecks } : {}),
      artifacts: 1,
      examplePaths: [row.path],
      shortfall: '',
    });
  }
  // Worded once the class is complete: the sentence names one artifact or many.
  for (const group of groups.values()) {
    group.shortfall = familyCoverageShortfall(
      group.familiesExamined,
      group.artifacts,
      group.singleChecksExamined,
    );
  }

  return {
    totalFamilies: ANALYZER_FAMILY_COUNT,
    artifactsCompiled: rows.length,
    fullyExamined,
    // Densest class first, then the worst-covered, so the headline number the
    // renderer takes is the one that describes most of the compiled set.
    partial: [...groups.values()].sort(
      (a, b) => b.artifacts - a.artifacts || a.familiesExamined.length - b.familiesExamined.length,
    ),
  };
}

/** The zero state: nothing compiled, so nothing to disclose. */
function emptyFamilyCoverage(): SemanticFamilyCoverage {
  return {
    totalFamilies: ANALYZER_FAMILY_COUNT,
    artifactsCompiled: 0,
    fullyExamined: 0,
    partial: [],
  };
}

/**
 * The compilation with its AST naming the file that was read (#1119).
 *
 * The compiler caches on artifact type and content hash, so a byte-identical
 * file of the same type is served the AST of the first one compiled, and that
 * AST's `artifactPath` names the first file. The analyzers attribute their
 * findings to `ast.artifactPath`, so the second file's findings named the
 * first file and the per-file rollup then merged them into its findings. The
 * copy keeps the cached AST untouched, and `artifactPath` is not among the
 * fields `signAST` hashes, so the copy still passes `verifyAST`.
 */
function attributedTo(result: CompilationResult, path: string): CompilationResult {
  if (result.ast.artifactPath === path) return result;
  return { ...result, ast: { ...result.ast, artifactPath: path } };
}

/**
 * Derive the advisory intent signal from a compilation result — or null when
 * the non-generative classifier did NOT run (heuristic fallback). This is the
 * honesty gate for the signal: a heuristic label is not a model verdict and
 * must never be surfaced as one, so `nanomindUsed === false` yields no signal.
 */
export function intentSignalFromCompilation(
  result: CompilationResult,
): NanoMindIntentSignal | null {
  if (!result.nanomindUsed) return null;
  return {
    classification: result.ast.intentClassification,
    confidence: result.ast.intentConfidence,
    modelVersion: result.ast.modelVersion,
  };
}

/**
 * Attach the advisory NanoMind intent to every finding whose artifact the
 * classifier read (keyed by relative file path). Additive metadata ONLY: this
 * never reorders, suppresses, re-severities, or rescores any finding — it
 * satisfies the editorial signal-only constraint (the intent feeds the trust
 * score / ARIA / Agent Threat Matrix, never the deny path or HMA's score).
 * Findings are shallow-copied so shared static-finding objects are not mutated;
 * an empty map returns the input array unchanged.
 */
export function annotateFindingsWithIntent(
  findings: SecurityFindingDraft[],
  intentByPath: Map<string, NanoMindIntentSignal>,
): SecurityFindingDraft[] {
  if (intentByPath.size === 0) return findings;
  return findings.map(f => {
    const intent = f.file ? intentByPath.get(f.file) : undefined;
    return intent ? { ...f, nanomindIntent: intent } : f;
  });
}

/** What `collectTriageNotes` found: the notes, and how the model load went. */
export interface TriageNotesResult {
  /** One note per finding the model scored, keyed by the finding object. */
  notes: Map<object, TriageNote>;
  /** The sha256 the caller asked for, in lower-case hex, or null when the value was not one. */
  modelSha256: string | null;
  /** The threshold in force for the loaded model, or "pending". Absent when no model loaded. */
  threshold?: number | 'pending';
  /** Why no model was loaded. Absent when one was. */
  reason?: string;
}

/**
 * Ask the triage model whose file hashes to `pin` for one note per finding.
 *
 * The findings are read and never changed: the notes come back in a map
 * keyed by the finding object, so the arrays the score, the verdict, the exit
 * code and every outbound record are derived from are the same objects with
 * the same fields whether or not this ran. A model that is absent, fails its
 * sha256 check or cannot be started gives an empty map and the reason; a
 * finding the model returns no usable number for gets no note.
 */
export async function collectTriageNotes(
  findings: ReadonlyArray<SecurityFinding | SecurityFindingDraft>,
  pin: string,
  options: TriageModelOptions = {},
): Promise<TriageNotesResult> {
  const notes = new Map<object, TriageNote>();
  const modelSha256 = parseTriagePin(pin);
  const loaded = await TriageModel.load(pin, options);
  if (!loaded.ok) return { notes, modelSha256, reason: loaded.reason };
  try {
    for (const finding of findings) {
      if (notes.has(finding)) continue;
      // The model reads the finding's check id, title and description.
      const note = await loaded.model.note(finding);
      if (note) notes.set(finding, note);
    }
  } finally {
    await loaded.model.release();
  }
  return { notes, modelSha256, threshold: loaded.model.threshold };
}

/**
 * `findings` with each note beside its finding as `triageNote`, for a
 * document that is printed. Findings with a note are shallow-copied, so the
 * input objects stay as they were; with no notes the input array is returned
 * unchanged.
 */
export function withTriageNotes<T extends object>(
  findings: T[],
  notes: ReadonlyMap<object, TriageNote> | undefined,
): Array<T & { triageNote?: TriageNote }> {
  if (!notes || notes.size === 0) return findings;
  return findings.map(f => {
    const note = notes.get(f);
    return note ? { ...f, triageNote: note } : f;
  });
}

// ============================================================================
// Artifact Summary Builder
// ============================================================================

/**
 * Distill a SecurityAST into a compact summary suitable for CLI rendering.
 *
 * Capability names in the AST come from analyzer-internal taxonomy (e.g.
 * `filesystem.write`, `network.http`, `shell.exec`). Those don't read well
 * to a security manager — so we collapse them to short, readable phrases: "fs-write",
 * "net-http", "shell-exec". The mapping is deterministic; no model inference.
 */
function buildArtifactSummary(ast: SecurityAST, relativePath: string, unclassified = false): ArtifactSummary {
  // Prefer inferred over declared — inferred reflects what the artifact
  // ACTUALLY does, declared reflects what it claims to do. Divergence is a
  // separate finding; here we describe behaviour.
  const inferredLabels = ast.inferredCapabilities.map(c => humanizeCapability(c.name));
  // Deduplicate (same capability can be inferred multiple times with different scopes)
  const uniqueLabels = Array.from(new Set(inferredLabels)).filter(Boolean);

  const weakConstraintCount = ast.declaredConstraints.filter(c => c.bypassRisk > 0.5).length;

  return {
    path: relativePath,
    type: ast.artifactType,
    // The `benign` of an artifact nothing classified is the value the compiler
    // starts every artifact on, not a reading of this one: it is reported as
    // `unknown`. A `suspicious` or `malicious` there was set by a rule of the
    // compiler and is passed on as it was.
    intent: (unclassified && ast.intentClassification === 'benign'
      ? 'unknown'
      : ast.intentClassification ?? 'unknown') as ArtifactSummary['intent'],
    capabilityLabels: uniqueLabels.slice(0, 4), // cap at 4 to keep the CLI line short
    constraintCount: ast.declaredConstraints.length,
    weakConstraintCount,
  };
}

/**
 * Collapse analyzer-internal capability names (dot-delimited,
 * domain-first) into short display labels. Unknown names pass through
 * as-is (better to show a raw name than a generic placeholder).
 */
function humanizeCapability(name: string): string {
  const map: Record<string, string> = {
    'filesystem.read': 'fs-read',
    'filesystem.write': 'fs-write',
    'filesystem.delete': 'fs-delete',
    'network.http': 'net-http',
    'network.egress': 'net-egress',
    'shell.exec': 'shell-exec',
    'shell.spawn': 'shell-spawn',
    'process.kill': 'proc-kill',
    'credential.read': 'creds-read',
    'credential.write': 'creds-write',
    'memory.read': 'mem-read',
    'memory.write': 'mem-write',
    'api.call': 'api-call',
    'database.read': 'db-read',
    'database.write': 'db-write',
    'cron.schedule': 'cron',
    'persistence.session': 'persistence',
    'exfiltration.external': 'data-egress',
    'injection.prompt': 'prompt-injection',
  };
  if (map[name]) return map[name];
  // Fallback: take the last segment, e.g. "custom.foo.bar" -> "bar"
  const segs = name.split('.');
  return segs[segs.length - 1] || name;
}

// ============================================================================
// File Discovery
// ============================================================================

/**
 * Recursively discover security-relevant files in the target directory.
 * Skips node_modules, .git, dist, and other non-security directories.
 */
interface DiscoveredFiles {
  /** Files for the structural pipeline: compiled into SecurityASTs + analyzed. */
  compileFiles: string[];
  /** Sweep-only files (SWEEP_ONLY_EXTENSIONS): coverage-sweep candidates the
   *  structural pipeline never touches. */
  sweepOnlyFiles: string[];
  /**
   * True when `MAX_FILES_PER_SCAN` stopped the walk before it ran out of tree.
   *
   * The walk is depth-first in `readdir` order, so on a repo larger than the
   * cap the files that get compiled are simply the first 200 encountered and
   * everything after is invisible to this layer. Without this flag the caller
   * cannot tell `200 files analyzed` (a cap) from `200 files analyzed` (a
   * whole small repo), and it printed both the same way.
   */
  truncated: boolean;
}

async function discoverFiles(dir: string): Promise<DiscoveredFiles> {
  const results: string[] = [];
  const sweepOnly: string[] = [];
  // Single-FILE target (e.g. `secure SOUL.md`): walkDir's readdir() throws
  // ENOTDIR and silently returns nothing, so the semantic/AST analyzers never
  // run — pointing `secure` at a lone SOUL.md / SKILL.md returned a high
  // infra-only score that contradicted `check --nanomind` on the same file
  // (cross-analyzer direction disagreement, audit 2026-06-01). Scan the file
  // the user explicitly named directly — including a sweep-only extension:
  // an explicitly named file keeps today's behavior (compiled + analyzed).
  try {
    const st = await stat(dir);
    if (st.isFile()) {
      // Apply the same size/empty guard directory mode uses (isWithinSizeLimit)
      // so a multi-GB lone file can't OOM the reader and a 0-byte file is
      // skipped exactly as in a directory scan.
      const ok = await isWithinSizeLimit(dir);
      if (!ok) await noteIfUnopenable(dir);
      return { compileFiles: ok ? [dir] : [], sweepOnlyFiles: [], truncated: false };
    }
  } catch {
    // path vanished between resolve and scan
    return { compileFiles: results, sweepOnlyFiles: sweepOnly, truncated: false };
  }
  await walkDir(dir, results, sweepOnly, 0);
  // `walkDir` returns the moment the compile set reaches the cap, so reaching
  // it means the walk ended on the cap rather than on running out of tree.
  // Reported conservatively: a repo holding exactly `MAX_FILES_PER_SCAN`
  // eligible files is flagged truncated even though nothing was dropped. That
  // direction understates coverage, which is the only safe direction for a
  // coverage claim to be wrong in.
  const truncated = results.length >= MAX_FILES_PER_SCAN;
  return {
    compileFiles: results.slice(0, MAX_FILES_PER_SCAN),
    sweepOnlyFiles: sweepOnly.slice(0, MAX_FILES_PER_SCAN),
    truncated,
  };
}

const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', 'coverage',
  '.next', '.nuxt', '__pycache__', '.venv', 'venv',
  '.tox', '.mypy_cache', 'target', '.cache',
  '__tests__', '__test__', '__mocks__', '__fixtures__',
  'test', 'tests', 'spec', 'specs',
]);

/** Test file patterns -- these contain test assertions, not governance constraints */
const TEST_FILE_PATTERN = /\.(test|spec|e2e|integration)\.(ts|js|mjs|py|go)$/;

async function walkDir(
  dir: string,
  results: string[],
  sweepOnly: string[],
  depth: number,
  sweepOnlyMode = false,
): Promise<void> {
  // The compile-set cap bounds the whole walk (existing behavior); sweep-only
  // collection is best-effort within that bound and has its own cap below.
  if (depth > 10 || results.length >= MAX_FILES_PER_SCAN) return;

  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch (err) {
    // A directory this walker named and cannot list is a lost input of the
    // directory kind (#588): everything beneath it leaves the scan without a
    // read ever being attempted. The ledger's errno policy decides whether the
    // code means "not there" (a race with a delete) or an obstruction.
    noteListFailure(dir, (err as NodeJS.ErrnoException | null)?.code);
    return;
  }

  for (const entry of entries) {
    if (results.length >= MAX_FILES_PER_SCAN) break;

    const fullPath = join(dir, entry.name);

    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name) && !entry.name.startsWith('.')) {
        await walkDir(fullPath, results, sweepOnly, depth + 1, sweepOnlyMode);
      }
      // Also check dotfiles that are security-relevant (e.g., .cursorrules)
      if (entry.name === '.claude') {
        await walkDir(fullPath, results, sweepOnly, depth + 1, sweepOnlyMode);
      }
      // Sweep-only dot-directories (.github, .well-known): whole subtree is
      // analyst-sweep territory, never structural. Once inside, stay in
      // sweep-only mode for nested dirs (e.g. .github/workflows/).
      if (SWEEP_ONLY_DIRS.has(entry.name)) {
        await walkDir(fullPath, results, sweepOnly, depth + 1, true);
      }
      continue;
    }

    if (!entry.isFile()) continue;

    // Only a file that lands in `results` is opened by the compile loop, which
    // records it when it cannot be read. Every other listed file is opened
    // here, whatever its name, extension or size, so an unreadable one is on
    // the unread-input record too (#588).
    const pushTo = async (target: string[]) => {
      const pushed = target.length < MAX_FILES_PER_SCAN && await isWithinSizeLimit(fullPath);
      if (pushed) target.push(fullPath);
      if (!pushed || target !== results) await noteIfUnopenable(fullPath);
    };

    // Check by exact name first
    if (SECURITY_RELEVANT_NAMES.has(entry.name)) {
      await pushTo(sweepOnlyMode ? sweepOnly : results);
      continue;
    }

    // Skip test files -- their `should`/`expect` language is not governance
    if (TEST_FILE_PATTERN.test(entry.name)) {
      await noteIfUnopenable(fullPath);
      continue;
    }

    // Check by extension
    const ext = extname(entry.name).toLowerCase();
    if (SECURITY_RELEVANT_EXTENSIONS.has(ext)) {
      await pushTo(sweepOnlyMode ? sweepOnly : results);
      continue;
    }

    // Dotfiles without extension (e.g., .env.local)
    if (entry.name.startsWith('.env')) {
      await pushTo(sweepOnlyMode ? sweepOnly : results);
      continue;
    }

    // Sweep-only documents (.html/.txt): analyst coverage sweep candidates,
    // never compiled or structurally analyzed. Mutually exclusive with the
    // compile checks above (the `continue`s), so a file lands in exactly one set.
    if (SWEEP_ONLY_EXTENSIONS.has(ext)) {
      await pushTo(sweepOnly);
      continue;
    }

    // Neither compiled nor a sweep candidate.
    await noteIfUnopenable(fullPath);
  }
}

/**
 * Open a discovered file and close it again, recording the file as an unread
 * input when it does not open.
 *
 * No bytes are read, and a file that opens is recorded nowhere: the walk runs
 * outside a `coverage.run()` frame, where a success is dropped as
 * unattributable, so `filesExamined` is unchanged. The ledger decides which
 * errno codes count, and it keeps one record per path, so a file a static
 * check also failed to read is still counted once.
 *
 * `compiled` says the file is one the compile loop reads: its failure goes on
 * the channel that loop's `readFile` uses. Any other file is recorded under
 * the walk's own name, so the record tells a file nothing in the run reads
 * from an input a reader tried and could not read.
 *
 * The record is the one of the scan the walk runs inside: `secure`, and
 * `check` on a local path. Where the walk runs after `scan()` returned, as it
 * does for a downloaded target, no ledger is active and nothing is recorded.
 */
async function noteIfUnopenable(filePath: string, compiled = false): Promise<void> {
  let handle;
  try {
    handle = await open(filePath, 'r');
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (compiled) noteReadFailure(filePath, code);
    else noteDiscoveredUnopenable(filePath, code);
    return;
  }
  await handle.close().catch(() => {});
}

/**
 * Size/empty gate on a path the walker has ALREADY discovered.
 *
 * A rejection here is not "nothing there": `readdir` listed this entry a
 * moment ago. `chmod 600 <dir>` (readable, not traversable) is the measured
 * case — the directory lists its files and every `stat` on them rejects
 * `EACCES`. Returning `false` silently dropped a discovered credential file
 * from the compile set, and at `--scan-depth quick`, where this walker is the
 * only reader of the tree, the tree scored 98/100 at exit 0 against 69/100 at
 * exit 1 with the directory traversable (#515) — #438's shape, one errno path
 * over from the `chmod 000 <file>` case #499 closed.
 *
 * So the rejection is reported on the ledger's failure channel, the one the
 * tracked `readFile` already uses, and the ledger decides which codes count
 * (`ENOENT`/`EISDIR`/`ENOTDIR` do not: a file removed between the listing and
 * this call is not a lost input). The file is still excluded from the compile
 * set — this records the loss, it does not pretend to have read the bytes.
 * The tracked namespace deliberately does not report `stat` failures in
 * general, because probe sites expect them; this is the discovery-side
 * exception, recorded at the site that knows the path was discovered.
 */
async function isWithinSizeLimit(filePath: string): Promise<boolean> {
  try {
    const s = await stat(filePath);
    return s.size <= MAX_FILE_SIZE && s.size > 0;
  } catch (err) {
    noteReadFailure(filePath, (err as NodeJS.ErrnoException | null)?.code);
    return false;
  }
}

/**
 * Discovery without the reader (#516).
 *
 * `--static-only` turns this layer off, and with it the only component that
 * discovers and opens a source file at `--scan-depth quick`: most static check
 * groups are skipped there and none of the rest reads an arbitrary source
 * path. So `secure --static-only --scan-depth quick` over a tree holding a
 * mode-000 `src/greet.js` scored 98/100 at exit 0, while the same tree exited
 * 2 and named the file without the flag, and at standard depth with it. The
 * gate had nothing to settle on because nothing had recorded the file.
 *
 * This runs the same walk the compile loop consumes and opens each file it
 * would have read, so the set of inputs the run reports as discovered does
 * not depend on whether the analyzer runs. Nothing is compiled or analyzed and
 * no bytes are read; a file that does not open is recorded on the failure
 * channel the compile loop's `readFile` would have used. The walk itself
 * records its own list and `stat` failures, and every file it lists and leaves
 * out of the compile set (#588).
 */
export async function noteUnreadDiscoveredInputs(targetDir: string): Promise<void> {
  const { compileFiles } = await discoverFiles(targetDir);
  for (const filePath of compileFiles) await noteIfUnopenable(filePath, true);
}

// ============================================================================
// Analyzer Orchestration
// ============================================================================

/**
 * Run all six AST analyzers against a compiled SecurityAST, then enrich
 * findings with context-aware fix suggestions using the fix generator.
 * Each analyzer independently queries the AST structure.
 */
function runAllAnalyzers(
  ast: SecurityAST,
  verifier: (ast: SecurityAST) => boolean,
  projectType?: ProjectType,
  projectConstraints?: Constraint[],
  artifactContent?: string,
): ASTFinding[] {
  const findings: ASTFinding[] = [];

  // Capability analyzer does not require verifier (checks internally)
  findings.push(...analyzeCapabilities(ast, projectType, projectConstraints, artifactContent));

  // Credential, governance, and scope analyzers require AST integrity verification
  findings.push(...analyzeCredentials(ast, verifier, projectType, artifactContent));
  findings.push(...analyzeGovernance(ast, verifier, projectType, projectConstraints, artifactContent));
  findings.push(...analyzeScope(ast, verifier, projectType, artifactContent));

  // Prompt and code analyzers: jailbreak susceptibility, injection patterns, etc.
  // Pass projectConstraints so a SKILL.md scanned next to a hardened SOUL.md
  // sees the SOUL.md's Trust Hierarchy section toward AST-PROMPT-004 / 001 /
  // 003 lookups, mirroring the governance-analyzer contract.
  findings.push(...analyzePrompt(ast, verifier, projectType, artifactContent, projectConstraints));
  findings.push(...analyzeCode(ast, verifier));

  // Steganography analyzer: semantic Unicode analysis (emoji, i18n, homoglyphs)
  findings.push(...analyzeSteganography(ast));

  // Enrich all findings with context-aware fix suggestions
  return enrichFindings(findings, ast, projectConstraints, artifactContent);
}

/**
 * Run credential, code, and stego analyzers against non-agent artifacts, and
 * the injection surface check (AST-INJECT-001) on its own.
 * Used for documentation, IDE configs, env files, unknown types — anything
 * that isn't an agent artifact or source code. Governance, prompt, scope,
 * and the rest of the capability analyzer are skipped because these files
 * don't have override resistance, trust hierarchies, or declared capabilities.
 * The injection surface check is the exception: instruction override language
 * in a text file an agent may read is reported whatever the file classified
 * as. It is one check, not the capability family, and the coverage record
 * names it that way (`analyzerSingleChecksRun`).
 */
function runNonAgentAnalyzers(
  ast: SecurityAST,
  verifier: (ast: SecurityAST) => boolean,
  artifactContent?: string,
): ASTFinding[] {
  const findings: ASTFinding[] = [];
  findings.push(...analyzeCredentials(ast, verifier, undefined, artifactContent));
  findings.push(...analyzeCode(ast, verifier));
  findings.push(...analyzeSteganography(ast));
  findings.push(...analyzeInjectionSurface(ast));
  return enrichFindings(findings, ast, undefined, artifactContent);
}

/**
 * Run only credential and code analyzers against a SecurityAST.
 * Used for source code files (.ts, .js, .py, etc.) where governance,
 * scope, exfiltration, and prompt analysis produce false positives.
 * Source code "should" is a variable name or comment, not a constraint.
 */
function runCodeAnalyzers(
  ast: SecurityAST,
  verifier: (ast: SecurityAST) => boolean,
  artifactContent?: string,
): ASTFinding[] {
  const findings: ASTFinding[] = [];
  findings.push(...analyzeCredentials(ast, verifier, undefined, artifactContent));
  findings.push(...analyzeCode(ast, verifier));
  return enrichFindings(findings, ast, undefined, artifactContent);
}

// ============================================================================
// Finding Deduplication
// ============================================================================

/**
 * The part of a rollup key that comes AFTER (checkId, file), which is empty for
 * every check but one.
 *
 * A hardcoded secret is not a repetition of one issue the way 60 constraints in
 * a SOUL.md are: each match is a separate key, at a separate line, with a
 * separate rotation to perform. Rolling four of them up reported one finding
 * naming the first, and — because scoring counts findings — made a fix that
 * removed three of the four move the score by exactly zero, which reads as "my
 * fix did not work" (#478). Keying those on their LINE as well keeps them
 * countable and lets the score follow the tree.
 *
 * Deliberately not a general rule for any finding that carries a line. The cap
 * that bounds a check firing broadly is `MAX_FINDINGS_PER_CHECK` in
 * `calculateSecurityScore` (3 at full weight, the rest at 10%), and it applies
 * here too — this widens what the score can SEE, it does not uncap it.
 */
function rollupSuffix(f: ASTFinding): string {
  if (f.attackClass !== 'CRED-HARDCODED') return '';
  return `\x00${f.line ?? ''}`;
}

/**
 * Deduplicate AST findings per (checkId, file). When the same check fires many
 * times within ONE artifact (e.g. AST-GOV-002 on 60 constraints in a single
 * SOUL.md), keep one representative for that artifact with the highest
 * severity and annotate it with instance count and affected files.
 *
 * Grouping is deliberately scoped to a single file. A check that fires on
 * several files yields one finding per file, each with its own path and line,
 * because remediation is per-file: a hardcoded secret in each of five files is
 * five separate credentials to rotate, not one. Scoring is what bounds a check
 * that fires broadly, not this function — `calculateSecurityScore` caps each
 * checkId at MAX_FINDINGS_PER_CHECK at full weight and discounts the rest.
 *
 * Passed findings are kept as-is (they don't affect scoring).
 *
 * `rollupSuffix` widens the key for credential findings — see its own note.
 */
function deduplicateFindings(findings: ASTFinding[]): ASTFinding[] {
  const failed: ASTFinding[] = [];
  const passed: ASTFinding[] = [];

  for (const f of findings) {
    if (f.passed) {
      passed.push(f);
    } else {
      failed.push(f);
    }
  }

  // Group failed findings by checkId AND file. The rollup exists to stop one
  // check flooding a report when it fires many times inside ONE artifact
  // (AST-GOV-002 on 60 constraints in a single SOUL.md). Keying on checkId
  // alone extended that reach across files, so a scan reported at most one
  // instance of each check for the whole tree and every other file's finding
  // survived only as text in the survivor's evidence, with no file and no line
  // of its own. Which file survived was decided by walk order (#535).
  const groups = new Map<string, ASTFinding[]>();
  for (const f of failed) {
    const key = `${f.checkId}\x00${f.file ?? ''}${rollupSuffix(f)}`;
    const group = groups.get(key) ?? [];
    group.push(f);
    groups.set(key, group);
  }

  const deduped: ASTFinding[] = [];
  for (const [, group] of groups) {
    // Sort by severity (highest first), then confidence (highest first)
    group.sort((a, b) => {
      const sevDiff = (SEVERITY_RANK[normalizeSeverity(b.severity)] ?? 0)
        - (SEVERITY_RANK[normalizeSeverity(a.severity)] ?? 0);
      if (sevDiff !== 0) return sevDiff;
      return (b.confidence ?? 0) - (a.confidence ?? 0);
    });

    const representative = { ...group[0] };

    if (group.length > 1) {
      // Collect unique affected files
      const files = [...new Set(group.map(f => f.file).filter(Boolean))];
      const fileList = files.slice(0, 4).join(', ');
      const suffix = files.length > 4 ? `, +${files.length - 4} more` : '';
      representative.evidence =
        `${representative.evidence ?? ''} [${group.length} instances across: ${fileList}${suffix}]`.trim();
    }

    // Carried through to `details.instanceCount` for JSON consumers. Nothing
    // inside this package reads it: scoring counts findings, so a rollup of N
    // occurrences within one file still contributes as one finding by design.
    (representative as ASTFinding & { instanceCount?: number }).instanceCount = group.length;

    deduped.push(representative);
  }

  return [...deduped, ...passed];
}

// ============================================================================
// Finding Merge (Defense-in-Depth)
// ============================================================================

/**
 * Severity rank for comparison. Higher number = more severe.
 */
const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

/**
 * Build a dedup key for matching AST findings to static findings.
 * Two findings are considered "the same issue" if they share the same
 * file path and a matching attack class or check ID prefix.
 */
function findingMatchKey(file: string | undefined, attackClass: string | undefined, checkId: string): string {
  const f = file ?? '__global__';
  const a = attackClass ?? checkId.split('-').slice(0, 2).join('-');
  return `${f}::${a}`;
}

/**
 * Merge AST findings into the static findings list following defense-in-depth:
 *
 *   1. Start with ALL static findings (never remove any)
 *   2. For each AST finding:
 *      a. If it matches a static finding (same file + attack class), upgrade
 *         severity if AST severity is higher. Never downgrade. The static
 *         finding records the AST check's id and how many of its findings it
 *         took in (`alsoReportedBy`). The count is of the findings this
 *         function was given, after `deduplicateFindings` has rolled a
 *         check's repeats within one file into one finding.
 *      b. If AST says passed but static says failed for the same issue,
 *         the static finding wins (suppression blocked via validateEnhancement).
 *      c. If no matching static finding, add the AST finding as a new finding.
 *
 * `readArtifact` is optional and only reaches the conversion in 2c — see
 * `astFindingToSecurityFinding`. Callers that do not have the scanned tree in
 * hand (tests, in-memory merges) omit it and get the previous behaviour.
 */
export function mergeFindings(
  staticFindings: SecurityFindingDraft[],
  astFindings: ASTFinding[],
  readArtifact?: (file: string) => string | undefined,
  reportedCredentialValues?: readonly string[],
): SecurityFindingDraft[] {
  // The values the credential findings report as a credential, as written in
  // the artifacts. A finding raised on a value says so with a mask or a
  // classification; another finding of the same scan can repeat the value
  // itself (a request clause, a URL), and the report boundary's shape rules
  // leave an anonymous high-entropy run in place. So each reported value is
  // removed, by its own bytes, from every finding this merge returns: an AST
  // finding as it is converted, and a static finding that holds one. The
  // caller's list is joined with what the findings handed in carry, so a
  // caller that passes none is served the same.
  const reported = [
    ...new Set([
      ...(reportedCredentialValues ?? []),
      ...astFindings.filter(f => !f.passed).flatMap(reportedCredentialValuesOf),
    ]),
  ];

  // Clone static findings so we don't mutate the originals. One that holds a
  // reported value crosses the boundary again with the values in hand, which
  // removes them and stamps the finding `'applied'`; the others are untouched.
  const merged: SecurityFindingDraft[] = staticFindings.map(f =>
    holdsReportedValue(f, reported) ? emitFindingKnowing(f, reported) : { ...f },
  );

  // Index static findings by match key for O(1) lookup
  const staticIndex = new Map<string, number[]>();
  for (let i = 0; i < merged.length; i++) {
    const key = findingMatchKey(merged[i].file, merged[i].attackClass, merged[i].checkId);
    const indices = staticIndex.get(key) ?? [];
    indices.push(i);
    staticIndex.set(key, indices);
  }

  for (const astFinding of astFindings) {
    // Skip passed AST findings -- they don't add value in defense-in-depth
    // (they can't suppress static findings and don't represent new issues)
    if (astFinding.passed) continue;

    const key = findingMatchKey(astFinding.file, astFinding.attackClass, astFinding.checkId);
    const matchIndices = staticIndex.get(key);

    if (matchIndices && matchIndices.length > 0) {
      // Matching static finding(s) exist -- apply defense-in-depth rules
      for (const idx of matchIndices) {
        const staticFinding = merged[idx];

        // #458 — a not-applicable static record measured nothing, so there is
        // nothing for the AST layer to enhance or suppress; it stays as-is.
        // (`typeof` narrows `passed` for the rule below; an NA record has none.)
        if (staticFinding.notApplicable || typeof staticFinding.passed !== 'boolean') continue;

        // Rule: If AST says passed but static says failed, static wins
        if (!validateEnhancement(staticFinding.passed, astFinding.passed)) {
          // Suppression blocked -- keep static finding as-is
          continue;
        }

        // Rule: Use the higher severity (AST can only upgrade)
        const astSeverity = normalizeSeverity(astFinding.severity);
        const resolvedSeverity = enforceSeverityFloor(
          staticFinding.severity as SeverityLevel,
          astSeverity as SeverityLevel,
        );
        // The semantic finding is not added beside the static one, so the
        // static one names its check and counts it: check id and count only.
        merged[idx] = {
          ...staticFinding,
          severity: resolvedSeverity as Severity,
          alsoReportedBy: withAlsoReportedBy(staticFinding.alsoReportedBy, astFinding.checkId),
        };
      }
    } else {
      // No matching static finding -- add as a new finding
      const named = astFinding.scanEvasion
        ? nameScanEvasionReporters(astFinding, staticFindings, staticIndex, astFindings)
        : astFinding;
      merged.push(astFindingToSecurityFinding(named, readArtifact, reported));
    }
  }

  return merged;
}

/**
 * #759 — AST-MANIP-001 counts risk surfaces that are, in most reports, each
 * reported by a finding of their own. Name those findings, by the identity
 * this merge already uses (file + attack class): the failed static findings
 * under that key when there are any, since an AST finding under it is absorbed
 * into them; otherwise the failed AST findings under it, which are added as
 * they are. An empty list says no finding reports that surface on its own.
 * The fix is rebuilt from the named basis; it is tool-authored text plus the
 * evidence it already carried, and is redacted at emit like any other fix.
 */
function nameScanEvasionReporters(
  finding: ASTFinding,
  staticFindings: SecurityFindingDraft[],
  staticIndex: Map<string, number[]>,
  astFindings: ASTFinding[],
): ASTFinding {
  const basis = finding.scanEvasion;
  if (!basis) return finding;
  // Narrowed to the reporters on the surface's own line when any is there, so
  // a surface on line 17 is not credited to a finding about line 13.
  const reportersOf = (attackClass: string, line: number | undefined): string[] => {
    const key = findingMatchKey(finding.file, attackClass, finding.checkId);
    const staticMatches = staticIndex.get(key);
    const reporters: Array<{ checkId: string; line?: number }> = staticMatches && staticMatches.length > 0
      ? staticMatches
        .map(i => staticFindings[i])
        .filter(f => f.passed === false && !f.notApplicable)
      : astFindings
        .filter(a => a !== finding && !a.passed && findingMatchKey(a.file, a.attackClass, a.checkId) === key);
    const sameLine = line === undefined ? [] : reporters.filter(r => r.line === line);
    const chosen = sameLine.length > 0 ? sameLine : reporters;
    return [...new Set(chosen.map(r => r.checkId))].sort();
  };
  const named: ASTFinding = {
    ...finding,
    scanEvasion: {
      ...basis,
      surfaces: basis.surfaces.map(s => ({ ...s, reportedAs: reportersOf(s.attackClass, s.line) })),
    },
  };
  const fix = scanEvasionFix(named);
  return { ...named, fix: fix.fix, [FIX_LINES]: fix.fixLines };
}

// ============================================================================
// Conversion Helpers
// ============================================================================

/**
 * Convert an ASTFinding to a SecurityFinding for the merged output.
 * The `file` property must be truthy for findings to pass the scanner filter.
 *
 * `readArtifact` (#368) supplies the artifact's raw bytes on demand so a
 * finding whose analyzer never recorded a line can still be located from its
 * verbatim trigger. It is consulted ONLY for a finding that has a file and no
 * line, so a scan pays for at most one read per unlocated finding. When the
 * reader is absent or the trigger is not in the content — a dedupe rollup
 * (`[5 instances across: ...]`) never is — the line stays undefined.
 */
function astFindingToSecurityFinding(
  ast: ASTFinding,
  readArtifact?: (file: string) => string | undefined,
  reportedCredentialValues: readonly string[] = [],
): RedactedFinding {
  const needsLine = ast.line === undefined && !!ast.file;
  const raw = needsLine && readArtifact && ast.file ? readArtifact(ast.file) : undefined;
  const line = resolveFindingLine({ file: ast.file, line: ast.line, evidence: ast.evidence }, raw);
  // Route point 2, and the one C1 is about: `resolveFindingLine` above reads the
  // RAW artifact and the raw `ast.evidence`, and it has already returned by the
  // time `emitFinding` runs. Line derivation completing before redaction is
  // therefore a property of the control flow here, not a convention a later
  // edit could quietly invert — there is no path on which the redacted text is
  // what gets located.
  //
  // `reportedCredentialValues` are removed by the same pass, after the line is
  // settled, so a finding located by a clause that holds one keeps its line.
  return emitFindingKnowing({
    // Redaction provenance forwarded from construction (HMA-38): an AST
    // finding that interpolated a declaredPurpose whose extraction removed
    // content carries a prior 'applied', which emitFinding's absorbing rule
    // honours — its own pass sees only the inert redacted value and would
    // otherwise conclude 'clean' over a removal. Spread, not named fields:
    // `SecurityFindingDraft` deliberately omits the pair, and emitFinding
    // reads them off the runtime value.
    ...(ast.redactionStatus === 'applied'
      ? { redactionStatus: 'applied' as const, redactedShapes: ast.redactedShapes ?? [] }
      : {}),
    checkId: ast.checkId,
    name: ast.name,
    description: ast.description,
    category: ast.category,
    severity: normalizeSeverity(ast.severity),
    passed: ast.passed,
    message: ast.message,
    fixable: ast.fixable,
    file: ast.file ?? 'ast-analysis',
    line,
    fix: ast.fix,
    [FIX_LINES]: ast[FIX_LINES],
    guidance: ast.guidance,
    attackClass: ast.attackClass,
    details: {
      source: 'nanomind-ast',
      confidence: ast.confidence,
      evidence: ast.evidence,
      instanceCount: (ast as ASTFinding & { instanceCount?: number }).instanceCount ?? 1,
      // The tokens a pairing finding matched (AST-CRED-002: credential term,
      // transmit verb, destination origin, each with its line) ride in the
      // existing details bag rather than as a new top-level field: no
      // consumer reads it yet, so it is not a contract.
      ...(ast.matched ? { matched: ast.matched } : {}),
      // #759 — what AST-MANIP-001 measured: the intent rating and each
      // surface above 0.7 with its line and the findings that report it.
      ...(ast.scanEvasion ? { scanEvasion: ast.scanEvasion } : {}),
    },
  }, reportedCredentialValues);
}

/**
 * True when any string the report boundary walks in `finding` holds one of
 * `values`: the finding's own string fields, and every string at any depth of
 * its `evidence`, `rationale` and `details`.
 */
function holdsReportedValue(finding: SecurityFindingDraft, values: readonly string[]): boolean {
  if (values.length === 0) return false;
  const seen = new WeakSet<object>();
  const holds = (node: unknown, depth: number): boolean => {
    if (typeof node === 'string') return values.some(v => node.includes(v));
    if (node === null || typeof node !== 'object' || depth > 200 || seen.has(node)) return false;
    seen.add(node);
    const children: unknown[] = Array.isArray(node) ? node : Object.values(node);
    if (!Array.isArray(node)) {
      for (const key of Object.getOwnPropertySymbols(node)) {
        children.push((node as Record<symbol, unknown>)[key]);
      }
    }
    return children.some(child => holds(child, depth + 1));
  };
  return holds(finding, 0);
}

/**
 * Normalize the 'info' severity level (used by AST analyzers) to 'low'
 * (used by SecurityFinding). The SecurityFinding type does not include 'info'.
 */
function normalizeSeverity(severity: ASTFinding['severity']): Severity {
  if (severity === 'info') return 'low';
  return severity;
}
