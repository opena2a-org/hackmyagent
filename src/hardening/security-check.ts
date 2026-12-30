/**
 * Security check types and interfaces
 */

import type { Evidence, Rationale, ConceptId } from '../types/finding-evidence';
import type { ShapeId } from '../types/credential-format';
// Type-only, and therefore erased: `finding-emit` imports types from here, so a
// value import would be a runtime cycle. This one is not.
import type { RedactedFinding } from './finding-emit';
import type { AlsoReportedBy } from './also-reported-by';
import { FIX_LINES } from './fix-lines';
import { KEEPS_FILE_IN_SWEEP } from './sweep-read';

export type Severity = 'critical' | 'high' | 'medium' | 'low';

/**
 * Project types for filtering relevant checks
 * - cli: Command-line tools (bin field in package.json)
 * - library: NPM packages for use by other code
 * - sdk: API client libraries/SDKs (openai, @anthropic-ai/sdk, etc.)
 * - webapp: Web applications (React, Vue, etc.)
 * - api: Backend API servers (Express, Fastify, etc.)
 * - mcp: MCP server implementations
 * - openclaw: OpenClaw AI agent projects (SKILL.md, HEARTBEAT.md)
 * - all: Applies to all project types
 */
export type ProjectType = 'cli' | 'library' | 'sdk' | 'webapp' | 'api' | 'mcp' | 'openclaw' | 'all';

/**
 * Which route the caller used to ask for a finding to be left out of the
 * report (#450). Named rather than a bare string so the disclosure can say
 * which knob was turned, and so a fourth channel cannot be added without
 * touching this union.
 *
 * Split by GATE SEMANTICS, which is the property a channel cannot be allowed
 * to get wrong: a presentational channel narrows the report and never the
 * verdict (the finding stays scored and in the exit code), while a scope
 * channel removes the finding from the score and the exit code because the
 * committed rule says that part of the tree is not the product. Every site
 * that partitions findings between `suppressed` and `outOfScope` routes
 * through `isScopeChannel`, so a fifth channel added to either half of the
 * union inherits the right gate behaviour instead of falling through a
 * string comparison onto the wrong side.
 */
export type ScopeChannel = 'hmaignore-path' | 'hmaignore-path-check' | 'ignorePaths';
export type PresentationalChannel = 'ignore-flag' | 'hmaignore-check';
export type SuppressionChannel = PresentationalChannel | ScopeChannel;

/**
 * The one spelling of "does this channel leave the exit code". Accepts any
 * string because the Row types on the wires keep `suppressedBy: string`
 * (open vocabulary, additive only).
 */
export function isScopeChannel(ch: string): ch is ScopeChannel {
  return ch === 'hmaignore-path' || ch === 'hmaignore-path-check' || ch === 'ignorePaths';
}

/**
 * The per-rule `.hmaignore` disclosure (CLI-local; terminal and `--json`
 * only). Present on `ScanResult` iff a `.hmaignore` file exists at the
 * target — even when `rules` is empty or every rule matched nothing — and
 * absent otherwise, so a document from a tree without the file is
 * byte-identical to one from before this field existed.
 *
 * Never on a wire: excluded from `SettledOutcome`, every publish payload and
 * every contribution event, because it necessarily carries paths and
 * free-text reasons, which the settled record excludes by construction.
 */
export interface HmaIgnoreDisclosure {
  /** '.hmaignore', relative to the target. */
  file: string;
  /**
   * `rule`, `path`, `checkId`, `reason` and `errors[].rule` are the text as
   * written up to 1024 characters (`HMAIGNORE_ECHO_MAX`). Longer text is cut
   * there and ends `… (<full length> characters)`; the rule itself is applied
   * in full.
   */
  rules: Array<{
    /** 1-based line in the file. */
    line: number;
    /** The line as written. */
    rule: string;
    channel: 'hmaignore-path' | 'hmaignore-check' | 'hmaignore-path-check';
    /** Present for hmaignore-path and hmaignore-path-check. */
    path?: string;
    /** Present for hmaignore-check and hmaignore-path-check; UPPER-CASED pattern. */
    checkId?: string;
    /** Trailing `# <reason>` text. */
    reason?: string;
    /** YYYY-MM-DD as written; only on active rules (a lapsed rule is an error). */
    expires?: string;
    /** Findings this rule removed from the report on this run. */
    matched: number;
    /**
     * Which findings those were: check, severity and the file the finding
     * cites (#465). `matched` alone could not say which rule excluded which
     * critical, so a path exclusion could not be audited. Present only when
     * `matched > 0`; `excluded.length === matched`. Local only, like the rest
     * of this record: it never rides a wire.
     */
    excluded?: Array<{ checkId: string; severity: string; file?: string }>;
    /** Line of the whole-path rule that absorbs this rule. */
    redundantTo?: number;
  }>;
  /** Unparseable, refused, lapsed or unreadable lines. Loud, and exit-neutral. */
  errors: Array<{ line: number; rule: string; error: string }>;
}

/**
 * #1033 — one `--fix` write that an `.hmaignore` rule refused: a whole-path
 * rule covering the file, or a `<path>:<CHECK>` rule for a check the fix
 * carries. CLI-local like `HmaIgnoreDisclosure`: it carries a path and the
 * rule text, so no wire builder reads it.
 */
export interface ExcludedFixWrite {
  /** The path the fix would have written, relative to the target. */
  file: string;
  /** 1-based `.hmaignore` line of the rule that excluded it. */
  line: number;
  /** That line as written, cut at HMAIGNORE_ECHO_MAX characters like the `hmaignore` disclosure (#1058). */
  rule: string;
  /** The checks whose fix was not written to this path. */
  checkIds: string[];
}

export interface SecurityCheck {
  id: string;
  name: string;
  description: string;
  category: string;
  severity: Severity;
  /** Function to detect if the issue exists */
  detect: () => Promise<CheckResult>;
  /** Function to fix the issue (if auto-fixable) */
  fix?: () => Promise<FixResult>;
}

export interface CheckResult {
  passed: boolean;
  message: string;
  details?: Record<string, unknown>;
}

export interface FixResult {
  success: boolean;
  message: string;
  details?: Record<string, unknown>;
}

export interface SecurityFinding {
  checkId: string;
  name: string;
  description: string;
  category: string;
  /**
   * Absent EXACTLY when `notApplicable` is set: a severity is a measured
   * weight, and a check that measured nothing has no honest value to put
   * here (#458). Every other finding carries one. Consumers that weigh or
   * render severity test `notApplicable` first (the render filter already
   * drops NA records from `result.findings`, so a post-filter consumer
   * narrows by that fact, not by inventing a default).
   */
  severity?: Severity;
  /**
   * Whether the check found its subject and MEASURED it clean.
   *
   * #458 — three states, not two. `true`: measured, clean. `false`: measured,
   * defective (or, for an absent-mitigation advisory, `file` is the path the
   * fix creates — GIT-001 / SANDBOX-001 shape). OMITTED: nothing was measured
   * and `notApplicable` says why. A consumer that reads `passed` as a boolean
   * turns the third state into whichever of the other two its comparison
   * favours (`!== false` credits an unmeasured control as passed, `!f.passed`
   * scores it as failed), so a consumer tests `notApplicable` first.
   */
  passed?: boolean;
  /**
   * #458 — the check's subject does not exist in this tree (a not-there errno:
   * `coverage-ledger.ts` `countsAsUnread` is false), so the check measured
   * nothing. `subject` names what was looked for (`Dockerfile`, `.mcp.json`,
   * `source files`); `reason` says why that makes the check not applicable
   * rather than failed. Carried WITHOUT `passed`, without severity weight and
   * without a score contribution (`countsAgainstScore` and `retainForVerdict`
   * both return false on it before reading anything else).
   *
   * Not for a subject that MUST exist: a required artifact's absence is a
   * failure with `file` set to the path the fix creates, never this. Any errno
   * other than not-there is an unread input (`buildUnreadInputFinding`), never
   * this either.
   *
   * `subject` and `reason` are EMITTER LITERALS: fixed strings in the check's
   * source, never scanned bytes and never derived from file content. That rule
   * is what keeps them outside the redaction boundary's byte-carrying set
   * (`finding-emit.ts` `BYTE_CARRYING_FIELDS`) without teaching the redactor
   * to walk nested fields.
   */
  notApplicable?: { subject: string; reason: string };
  message: string;
  fixable: boolean;
  fixed?: boolean;
  fixMessage?: string;
  /** Set after fix: true if re-scan confirms the issue is resolved */
  fixVerified?: boolean;
  /** Set in dry-run mode to indicate this would be fixed */
  wouldFix?: boolean;
  /**
   * This finding sits inside the archive base an earlier version of
   * HackMyAgent wrote into the target (`<target>/.hackmyagent-backup/`,
   * resolved by identity like every other archive question). `--fix` stores
   * its backups outside the scanned tree since #376, so only archives written
   * before that are found here.
   *
   * #383 — attribution only: the finding counts against the score and the
   * verdict unchanged, and no second score is derived from it. It exists so the
   * report can say why the score sits where it does, and so the next steps do
   * not point at `secure --fix`, `fix-all` or `protect` for findings those
   * commands never edit.
   *
   * A directory merely named `.hackmyagent-backup` anywhere else in the tree is
   * not the archive base and is never flagged.
   */
  inArchive?: boolean;
  /**
   * The USER asked for this finding to be left out of the report — `--ignore`,
   * an `.hmaignore` check-ID pattern, or an `.hmaignore` path pattern.
   *
   * #450. It is MARKED, not removed. A suppressed finding still counts toward
   * `score`, `rawScore`, the verdict band and the exit code; it is dropped from
   * the rendered findings LIST and disclosed by name on a `Suppressed` line.
   * Declining to look at a check may not make a tree score better than looking
   * at it, and before this flag existed it did: one `--ignore` moved
   * `corpus/repo/buggy/leaky-env-example` from 69/100 exit 1 to 98/100 exit 0
   * with the credential verdict gone and nothing in the output naming the
   * suppression.
   *
   * Marking rather than filtering is deliberate. Every score and exit path in
   * this codebase keys off `countsAgainstScore` (`src/ui/verdict-band.ts`),
   * which is documented there as the single predicate behind both the score and
   * the fail direction — so leaving these findings in the array makes all five
   * output channels honest without five separate repairs, and inverts the
   * failure mode: a display site that forgets to filter shows a suppressed
   * finding (loud, safe) instead of laundering the score (silent, not).
   */
  suppressed?: boolean;
  /** Which suppression channel asked for it. Set whenever `suppressed` is. */
  suppressedBy?: SuppressionChannel;
  /** File path where the issue was found (relative to scan directory) */
  file?: string;
  /**
   * For `SCAN-UNREAD-001`: whether `file` names a file the scan could not read
   * or a directory it could not list (#588). Absent on every other finding.
   */
  kind?: 'file' | 'directory';
  /** Line number in the file where the issue was found */
  line?: number;
  /**
   * #536 — the commit `file` and `line` are read at, for a finding from the
   * git history (`secure --scan-history`). The path need not exist in the
   * working tree; the citation is `commit:file:line`. Absent on every finding
   * read from the tree. Full object name, hex only.
   */
  commit?: string;
  /** Runnable command or concise action to fix this issue */
  fix?: string;
  /**
   * #367 — `fix` as the lines its producer authored, carried beside the
   * joined string rather than recovered from it: a boundary between elements
   * is trusted line structure, a newline inside an element is not. Holds only
   * while the elements join to `fix`; `emitFinding` drops a pair that
   * disagrees. Text channel only: the key is a symbol, which `JSON.stringify`
   * never serializes, so no JSON channel carries it from any site.
   */
  readonly [FIX_LINES]?: readonly string[];
  /**
   * #1305 — the finding does not stand in for the `--nanomind` coverage
   * sweep's read of its file: the sweep reads the file as it would without
   * the finding. Set by the producer of the route, never from the scanned
   * content. The key is a symbol, so no JSON channel carries it.
   */
  readonly [KEEPS_FILE_IN_SWEEP]?: true;
  /**
   * Remedy to cite when the auto-fix ran but the verification pass proved it
   * did not land. `fix` normally names the auto-fix itself, which is a dead
   * end once that auto-fix is the thing that failed. Checks that have a
   * runnable manual equivalent supply it here.
   */
  manualFix?: string;
  /** Human-readable explanation of why this matters and how to remediate */
  guidance?: string;
  /** Attack taxonomy class this finding maps to (e.g., "CRED-HARVEST") */
  attackClass?: string;
  /**
   * Matrix technique ids of this finding's check (such as T-3006): the
   * primary id first, then related ids, or an empty list when the vendored
   * mapping gives the check none. Set by `enrichWithTaxonomy` from the check
   * id alone, and again by `setTechniqueIds` once the scan's list is final,
   * so a finding added after the enrichment carries it; see `technique-map.ts`.
   */
  techniqueIds?: string[];
  /**
   * The other checks whose findings of the same issue this finding took in,
   * each with how many, ordered by check id. Set by `mergeFindings`
   * (`src/nanomind-core/scanner-bridge.ts`) when a semantic finding shares
   * this finding's file and attack class and is therefore not added beside
   * it. Absent on a finding that took nothing in. Check ids and counts only:
   * see `also-reported-by.ts`.
   */
  alsoReportedBy?: AlsoReportedBy[];
  details?: Record<string, unknown>;
  /**
   * Structured evidence (positive | absence | mixed). Optional in v0.21.x;
   * mandatory in v0.22+. See `src/types/finding-evidence.ts`.
   */
  evidence?: Evidence;
  /** Plain-English rationale grounded in the evidence. Optional in v0.21.x. */
  rationale?: Rationale;
  /** Tag for an unfamiliar primitive the fix recommends (renderer dedupes per scan). */
  concept?: ConceptId;
  /**
   * Advisory NanoMind read of the artifact this finding sits in. Signal-only —
   * it is consumed by the trust score, ARIA, and the Agent Threat Matrix and
   * NEVER affects this finding's severity, pass/fail, or the computed score.
   * Present only when the non-generative classifier actually ran on the artifact
   * (not the heuristic fallback). See `NanoMindIntentSignal`.
   */
  nanomindIntent?: NanoMindIntentSignal;
  /**
   * Always present. Whether this finding's byte-carrying fields passed the
   * redaction boundary (`emitFinding`), and what the boundary concluded.
   *
   * `'unverified'` is the DEGRADED value, not an initializer: no construction
   * path sets it — every construction emits. It is what a publish boundary
   * would stamp on a finding-shaped value carrying no redaction provenance IF
   * its fail-mode were not to throw — an explicit unknown, never a claim of
   * cleanliness. Under the shipped fail-mode (ruled 2026-08-21, throw
   * in every environment) it has no producer, and `assertRedactionProvenance`
   * REJECTS it at every publish boundary: it may exist on a value in process,
   * it may never cross a channel. (A 2026-08-21 ruling corrected the
   * earlier "INITIALIZER" wording here, which described semantics nothing
   * implemented — the reader is the implementation now.)
   *
   * `[ABDEL]` 2026-08-13 (D3). Field name, type and the always-present rule are
   * FROZEN, as is the closed three-member union.
   */
  redactionStatus: 'applied' | 'clean' | 'unverified';
  /**
   * Always present. Registry shape ids the redactor resolved FROM THE VALUE.
   *
   * `[]` unless `'applied'` — and `'applied'` with `[]` is valid and honest,
   * because a key-name or context heuristic resolves no shape (C9). Sorted and
   * deduped.
   *
   * `ShapeId`'s MEMBERSHIP is deliberately open (22 today; GAP-8 grows it).
   * `readonly ShapeId[]` here, `string[]` in the published schema — consumers
   * MUST tolerate an id they have not seen. Do not publish this as a
   * string-literal union: that freezes the vocabulary by accident and makes
   * every future credential shape a breaking change.
   *
   * Forbidden on this pair, now and after the freeze: `redactionCount`, byte
   * offsets, any length / `totalChars` / `byteLength` / character count, any
   * preserved prefix or suffix, any hash or fingerprint of the body, salted or
   * not. The predicate: a redaction field may carry CLASSIFICATION, never a
   * MEASUREMENT OF THE BODY.
   */
  redactedShapes: readonly ShapeId[];
}

/**
 * What a PRODUCER writes: every field of a finding except the two the
 * redaction boundary stamps.
 *
 * A detector cannot write `redactionStatus` or `redactedShapes`, because a
 * detector is not in a position to know them — only `emitFinding`
 * (`src/hardening/finding-emit.ts`) is. Producer-side accumulators, the private
 * check methods that fill them, and every hand-written adapter therefore carry
 * `SecurityFindingDraft[]`; the two redaction fields appear exactly when a value
 * crosses the boundary and not one line earlier.
 *
 * This is the type that makes the boundary provable rather than asserted. The
 * settlement brief's claim that four route points cover every construction site
 * was an unverified premise (rejected as such in review): with the two fields
 * REQUIRED on `SecurityFinding`, the compiler enumerates the real set, and it
 * found three producers the four-point route set did not name
 * (`skill-capability-validator.ts:167`, `cli.ts:4341`, `cli.ts:1575`).
 */
export type SecurityFindingDraft = Omit<
  SecurityFinding,
  'redactionStatus' | 'redactedShapes'
>;

/**
 * Per-artifact advisory classification from the NanoMind non-generative
 * classifier (Mamba-TME ONNX — run in-process or via the local daemon), as the
 * compiler determined it for the whole artifact. This is the model's inference
 * with deterministic safety adjustments applied (e.g. a regex manipulation guard
 * may elevate a benign model label to `suspicious`); it is NOT the raw,
 * uninterpreted ONNX argmax. Attached to every finding on that artifact as a
 * signal for downstream consumers (trust score / ARIA / Agent Threat Matrix).
 * Purely informational: it does not enter HMA's severity, scoring, or any deny
 * path. Because the judgment is a classification (not a generation), an artifact
 * cannot hijack the judge by embedding instructions in its own text.
 */
export interface NanoMindIntentSignal {
  /** Classifier verdict for the whole artifact (with deterministic safety adjustments). */
  classification: 'benign' | 'suspicious' | 'malicious';
  /** Classifier confidence in [0, 1]. */
  confidence: number;
  /** NanoMind model version that produced the classification (e.g. nanomind-tme-v0.5.0). */
  modelVersion: string;
}

/**
 * One link the scan refused to follow (see `ScanResult.withheldLinks`).
 * `retarget` is the operator-facing instruction: the scan target that would
 * include the file, spelled as a runnable command.
 */
export interface WithheldLinkRecord {
  rel: string;
  resolved: string;
  call: string;
  retarget: string;
}

export interface ScanResult {
  timestamp: Date;
  platform: string;
  /** Detected project type */
  projectType: ProjectType;
  /**
   * Filtered findings (failed checks with file paths) - for CLI display.
   *
   * `RedactedFinding`, not `SecurityFinding`: this is what makes C10's brand
   * load-bearing rather than decorative. A `ScanResult` cannot be built from
   * findings that did not cross `emitFinding`, because no other module can
   * produce the brand — so a future channel that assembles its own result is a
   * COMPILE error rather than a silent leak.
   */
  findings: RedactedFinding[];
  /** All findings including passed checks - for benchmark evaluation. Branded
   *  for the same reason: it is a second published channel, not a view. */
  allFindings?: RedactedFinding[];
  /**
   * Composite score as rendered and published. Clamped out of the "good"
   * band whenever the scan's own verdict is fail-direction (>=1 critical or
   * high), so the number can never read "good" next to a "Not safe" verdict
   * (#259). When `scoreClamped` is true this is less than `rawScore`.
   */
  score: number;
  maxScore: number;
  /**
   * Pre-clamp composite, straight from `calculateSecurityScore`. Preserved
   * so the clamp is information-adding rather than information-destroying —
   * same shape as the scan-soul #206/#251 clamp.
   */
  rawScore?: number;
  /** True when `score < rawScore` because the verdict is fail-direction (#259). */
  scoreClamped?: boolean;
  /**
   * Path to this run's backup directory (only set when autoFix is true and not
   * dryRun). It is under the per-user backup store, outside the scanned tree
   * (#376), so no later scan of the tree reports its copies.
   */
  backupPath?: string;
  /** True if this was a dry-run (no changes made) */
  dryRun?: boolean;
  /** True if all fixes completed atomically (or rolled back on failure) */
  atomicFix?: boolean;
  /** List of check IDs that were ignored */
  ignored?: string[];
  /**
   * Findings an `.hmaignore` PATH rule put out of scope (#450).
   *
   * Not in `findings`, not in `score`, not in the exit code — a path rule is a
   * scope statement ("this part of the tree is not my product"), the same
   * statement as scanning a subdirectory, and a smaller target honestly scores
   * differently. This array is the only record that the scan was narrowed, so
   * it is what stops the narrowing being silent, and every renderer is expected
   * to surface it. Identity only, per `summarizeSuppressed`.
   *
   * Distinct from a check-ID suppression (`--ignore`, an `.hmaignore`
   * `!CHECK-ID` line), which is NOT a scope change: the check ran over the whole
   * tree and matched, so it stays in `findings` marked `suppressed` and keeps
   * counting.
   */
  outOfScope?: Array<{ checkId: string; name: string; category: string; severity: string; count: number; suppressedBy: string }>;
  /**
   * Check IDs the caller suppressed with `--ignore` or an `.hmaignore`
   * `!CHECK-ID` rule (#450).
   *
   * NOT in `findings`, because that array is also the input to the `--fix`
   * governance auto-fix, the Registry publish payload, `allFindings` in
   * `--json`, and every report format — leaving suppressed entries in it made
   * `secure --fix --ignore X` write a `SOUL.md` for the suppressed check and
   * made `--json` ship the finding's plaintext credential evidence.
   *
   * Their penalties ARE in `score`, and any code that re-derives a score, a
   * verdict band or an exit code from `findings` must add them back with
   * `expandSuppressed` or the laundering this field exists to stop comes back.
   */
  suppressed?: Array<{ checkId: string; name: string; category: string; severity: string; count: number; suppressedBy: string }>;
  /**
   * The per-rule `.hmaignore` disclosure. Present iff the file exists at the
   * target. Carried on `ScanResult` (the `secure --json` document spreads
   * `...result`), never on `SettledOutcome` or any wire builder — the wires
   * test in `__tests__/registry` and the key-collision assertion in
   * `settled-outcome.ts` are the guards.
   */
  hmaignore?: HmaIgnoreDisclosure;
  /**
   * #1033 — `--fix` writes an `.hmaignore` rule refused, each with the rule
   * line. Absent (not empty) when no write was refused, so a run without one
   * produces an unchanged document. Never on a wire, like `hmaignore`.
   */
  fixWritesExcluded?: ExcludedFixWrite[];
  /** Semantic analysis summary (Layer 2 + Layer 3) */
  semanticAnalysis?: {
    layer2Findings: number;
    layer3Findings: number;
    llmCost?: number;
    cachedResults?: number;
  };
  /**
   * Links inside the scanned tree that resolve outside it and were therefore
   * NOT read. Confinement is the default and only mode: the scanned tree
   * decides what it contains, not where the scanner's reads go. Each entry
   * names the link as the tree spells it, where it resolves, the operation
   * withheld, and the retarget instruction. Disclosed on every report
   * channel; never an unread input, never a finding, never an exit-code
   * change. Absent (not empty) when nothing was withheld.
   */
  withheldLinks?: WithheldLinkRecord[];
  /**
   * #536 — what the git history pass read, present only when the run asked for
   * it (`secure --scan-history`). `commitsScanned` counts distinct commits
   * whose changes were read; `since` is the boundary ref as given;
   * `credentialsFound` counts distinct values before any suppression, so a
   * reader can tell "read N commits, found nothing" from "did not look".
   */
  history?: { commitsScanned: number; since?: string; credentialsFound: number };
  /**
   * Summaries of AI runtimes installed on this machine but OUTSIDE the scan
   * target (`~/.openclaw`, `~/.nemoclaw`, ...).
   *
   * Ruled 2026-08-03: reported, never scored. Nothing here has ever been
   * counted in `findings`, `score`, or the exit code — a directory-scoped
   * score has to mean the directory, or `--fail-below` is not a CI gate.
   * Consumers that aggregate `findings` get the target's findings only.
   */
  machinePosture?: MachinePostureSummary[];
  /**
   * What this scan ACTUALLY examined, measured at runtime.
   *
   * Before this existed, the Observations block derived its coverage claim
   * from `TAXONOMY_MAP` — the configured check set — so `310 static · 0
   * skipped · (all clear)` was printed identically whether the checks ran
   * against the tree or not. Measured on a 529-file repo carrying a planted
   * credential and a `curl … | sh`, the output was byte-identical to the
   * unplanted tree's. Every field here is evidence from the run.
   */
  coverage?: {
    /** Distinct files inside the target whose contents the scan read. */
    filesExamined: number;
    /** Per-check-method execution records. */
    executions: CoverageCheckExecution[];
    /** Caps that stopped a layer short of the whole tree. */
    truncations: CoverageTruncationRecord[];
    /**
     * What the decode-then-rescan pass did, and the bound it did it under.
     *
     * Present whenever the pass ran (`standard` and `deep`), `payloads: 0`
     * included — an artifact set with nothing encoded in it is a MEASUREMENT,
     * and omitting the block there would make "nothing was encoded" and "the
     * pass never ran" the same absence. Absent at `--scan-depth quick`, where
     * the pass is one of the checks the depth skips.
     *
     * `maxDepth` is carried even when no chain came near it, because the
     * question a reader has about a bounded decoder is what the bound IS, and a
     * number that only appears once it bites cannot be checked in advance.
     */
    decode?: CoverageDecodeRecord;
    /** Distinct files read per category. Counts only — never filenames. */
    filesReadByCategory?: Record<string, number>;
    /**
     * Inputs inside the target that were discovered and could not be read —
     * `EACCES`, `EPERM`, `EIO` and every other errno EXCEPT the three that mean
     * "no file of the kind sought is at that path": `ENOENT` (nothing there),
     * `EISDIR` (a directory there) and `ENOTDIR` (a path component is a file).
     * Those three are excluded because a probe for a config spelling that does
     * not exist found nothing to examine, which is honest, and is the case
     * `tracked-fs` attributes on resolve for.
     *
     * `coverage-ledger.ts`'s `countsAsUnread` is the single authority on that
     * set; this sentence must be read as describing it, never as a second copy.
     * #438's design brief named `EISDIR` as a code that SHOULD gate — counting
     * it fires on every real repository (9 on hackmyagent's own tree, 10 on
     * atlas), which is why the measurement overrode the brief.
     *
     * The unit `secure`'s completeness gate is derived from (#438). It is
     * deliberately not a files-read threshold: the reverted fix moved the bar
     * from 0 files to 1, and `secure --fix` then satisfied its own gate by
     * writing a `.gitignore` into the target and scoring itself 100/100. An
     * unread input cannot be cleared by writing a new readable file — the
     * `EACCES` recorded on the other one is still there.
     *
     * Counts and errno codes, never paths. The paths reach the user through a
     * finding, which is the channel that carries `file:line` and a fix.
     *
     * `count` includes BOTH kinds of lost input: a file the scan discovered
     * and could not read, and a directory it discovered and could not list
     * (#588) — one unit per obstruction, never an estimate of what a directory
     * hid. `directories` is the kind split and is always present, `0` included.
     */
    unreadableInputs?: { count: number; codes: Record<string, number>; directories: number };
    /**
     * FAILED checks that MATCHED something in the tree and were dropped from
     * `findings` anyway, because the check's prefix is out of scope for the
     * detected project type.
     *
     * Evidence-bearing only: every entry corresponds to a finding that carried
     * a file. Failed checks with nothing to point at — "no rate limiting
     * detected" on a library with no HTTP server — are counted in
     * `unevidencedFailures` instead, because they report an absence rather
     * than a discovery and do not make a `clear` claim false.
     *
     * Exists so the renderer cannot report a category `clear` while that
     * category holds a real detection nobody was shown (#421). `clear` is a
     * claim of "examined and found nothing"; a hidden match makes it false.
     * This is the same contract as the coverage object itself, one layer
     * deeper: that stopped an UNEXAMINED category printing clear, this stops
     * an examined-but-silenced one.
     *
     * Carries the check's own identity ONLY — no file paths and no messages,
     * so it keeps the "never emit read paths" discipline of the fields above.
     * These are the identity fields the renderer's category classifier reads
     * (it also reads `passed`, which the consumer supplies as `false`), which
     * is the point: the consumer classifies these through the SAME function it
     * classifies real findings with, so the two cannot drift into different
     * category vocabularies. (`LOG-*` findings carry `category: 'logging'` but
     * render under the label `audit` — a set keyed by the raw category would
     * silently never match.) Keep `passed` at the consumer: a stored row that
     * carries it is finding-shaped to the publish-boundary reader, and must
     * then be built through `emitFinding`, as `expandSuppressed` builds its
     * stubs (#552).
     *
     * Findings the USER suppressed (`--ignore`, `.hmaignore`) are deliberately
     * absent: that suppression was requested, and is already disclosed
     * through `ignored`.
     */
    suppressedFailures?: Array<{
      checkId: string;
      name: string;
      category: string;
      severity: string;
    }>;
    /**
     * Count of failed checks that produced no evidence — an absent mitigation
     * rather than a discovery — and were therefore not shown.
     *
     * A count and not a list on purpose. These are dominated by checks that
     * cannot pass on a project shape that does not need them (`SQL Injection
     * Protection` on a library with no database), so naming them per category
     * would read as an accusation with no path forward. The number exists so
     * the volume is visible and can be attacked at the check level later.
     */
    unevidencedFailures?: number;
    /**
     * #1010 — each `dist/` directory the source walkers did not enter, by
     * target-relative path, with the number of files under it. The walkers
     * skip `dist/` as build output unless the run includes it
     * (`ScanOptions.includeDist`, `secure --include-dist`); on an extracted
     * package it is the code that runs, and `filesExamined` alone could not
     * tell a caller that it was never read.
     *
     * Absent when nothing was skipped, including every run that walked
     * `dist/`. Not part of `unreadableInputs`: these were left out by
     * policy, not lost to an error, so they do not move the exit code.
     */
    skippedDirectories?: SkippedDirectoryRecord[];
    /**
     * #358 — each dot-directory (`.github`, `.vscode`) the source walkers and
     * the semantic analysis did not enter, by target-relative path, with the
     * number of files under it. A check that looks for a named file, and the
     * pass that decodes encoded text, may still have read a file there; the
     * directory was not analyzed the way a scan of it alone analyzes it.
     * `.claude` is analyzed and `.git` is git's own store: neither is listed.
     *
     * Absent when there is none. Not part of `unreadableInputs`: these were
     * left out by policy, not lost to an error, so they do not move the exit
     * code.
     */
    skippedDotDirectories?: SkippedDirectoryRecord[];
    /**
     * Each top-level entry of the scanned tree that is not a regular file, a
     * directory, or a symbolic link to either (a FIFO, a socket, a device),
     * by target-relative name, with its type. The checks that read every
     * top-level file (SEC-003 and the source checks) do not open these: a
     * FIFO with no writer blocked the read and the scan never finished.
     *
     * Absent when there is none. Not part of `unreadableInputs`: these were
     * left out by policy, not lost to an error, so they do not move the exit
     * code.
     */
    skippedEntries?: SkippedEntryRecord[];
    /**
     * Env and config files deep analysis found and did not send to the
     * analysis provider, by target-relative path, with the reason. Withheld by
     * design: Layers 1 and 2 examined each one on this machine, so it is not an
     * unread input, not counted as analysed by Layer 3, and not a failed
     * analysis. Absent when the run did not ask for deep analysis or found no
     * such file.
     */
    withheldFromLayer3?: Array<{ path: string; reason: string }>;
  };
}

/** A directory the source walkers skipped by policy. See `coverage.skippedDirectories` and `coverage.skippedDotDirectories`. */
export interface SkippedDirectoryRecord {
  /** Target-relative, `/`-separated. Never absolute. */
  path: string;
  /** Regular files under it, symlinks not followed. */
  files: number;
  /** Set when the count stopped at its bound, so `files` is a lower bound. */
  countCapped?: true;
}

/** A top-level entry no check opened because it is not a regular file. See `coverage.skippedEntries`. */
export interface SkippedEntryRecord {
  /** Target-relative name. Never absolute. */
  path: string;
  /** What it is: `FIFO`, `socket`, `character device`, `block device`, or a symbolic link to one. */
  type: string;
}

/** One check method's execution record. Mirrors `CheckExecution`. */
export interface CoverageCheckExecution {
  method: string;
  prefixes: string[];
  completed: boolean;
  filesRead: number;
  pathsInspected: number;
  skipReason?: string;
  error?: string;
}

/**
 * What the decode-then-rescan pass examined. Mirrors `DecodeCoverage`.
 *
 * Counts only — never a payload, never a path. The decoded text reaches the
 * user through the finding that names it, which is the channel that carries
 * `file:line`, a fix, and the redaction boundary.
 */
export interface CoverageDecodeRecord {
  /** The recursion bound (`MAX_DECODE_DEPTH`), whether or not it was reached. */
  maxDepth: number;
  /** Artifacts whose contents the pass read. */
  artifactsRead: number;
  /** Of those, how many carried at least one decodable payload. */
  artifactsWithPayloads: number;
  /** Decoded payload spans across the tree. */
  payloads: number;
  /** Deepest chain actually decoded. `<= maxDepth`. */
  deepestDepth: number;
  /**
   * At least one chain still had something decodable when the bound stopped
   * it, so plaintext below that point was NOT examined by any rule. Reported
   * per artifact as `SCAN-DECODE-BOUND`.
   */
  haltedAtBound: boolean;
}

/** One cap that stopped a layer short. Mirrors `CoverageTruncation`. */
export interface CoverageTruncationRecord {
  layer: string;
  cap: number;
  prefixes: string[];
  reason: string;
}

/**
 * One auto-detected AI runtime outside the scan target: the SUMMARY of scanning
 * it, not its findings. A real `~/.openclaw` measured 1780 findings — enumerating
 * them into a target-scoped report buries the target's own.
 */
export interface MachinePostureSummary {
  /** Vendor label, e.g. `OpenClaw`. */
  name: string;
  /** Home-relative display path (`~/.openclaw`). Never the absolute path. */
  dir: string;
  /**
   * Runnable command that scans this scope properly, or `null` when no correct
   * command can name the path — a home directory carrying a control byte has no
   * truthful citation, and the `<dir>` placeholder is shell redirection.
   */
  scanCommand: string | null;
}

/**
 * Lifecycle stages for context evolution analysis.
 *
 * Stage 0 (static): Current HMA scan -- files on disk as-is.
 * Stage 1 (assembly): System prompt assembly simulation -- models how
 *   components (SOUL.md, tool descriptions, memory, user prefs) combine
 *   into the final system prompt, detecting injections that survive assembly.
 * Stage 2 (runtime): Future -- runtime behavior monitoring via ARP.
 */
export type LifecycleStage = 0 | 1 | 2;

/**
 * A component that contributes to the assembled system prompt.
 * Each component has a source file, role, and raw content.
 */
export interface AssemblyComponent {
  /** Source file path (relative to scan directory) */
  source: string;
  /** Component role in the assembly pipeline */
  role: 'soul' | 'toolDescription' | 'memory' | 'userPreference' | 'conversationHistory' | 'systemInstruction';
  /** Raw content before assembly */
  content: string;
  /** Byte offset in the assembled prompt where this component starts */
  assembledOffset?: number;
  /** Byte length of this component in the assembled prompt */
  assembledLength?: number;
}

/**
 * Result of an assembly-stage interaction analysis.
 * Tracks which components combined to create a finding.
 */
export interface AssemblyInteraction {
  /** Components involved in this interaction */
  components: string[];
  /** Type of cross-component attack detected */
  attackType: 'crossComponentInjection' | 'displacementAttack' | 'priorityHijack' | 'instructionDilution' | 'semanticSplit';
  /** The assembled text segment that triggered detection */
  assembledSegment: string;
  /** Confidence that this is a real attack (0-1) */
  confidence: number;
}

/**
 * Wraps a ScanResult with lifecycle stage metadata.
 * Stage 0 results are backward-compatible with plain ScanResult.
 */
export interface LifecycleScanResult {
  /** The lifecycle stage this result covers */
  stage: LifecycleStage;
  /** The underlying scan result for this stage */
  scanResult: ScanResult;
  /** Components discovered during assembly simulation (Stage 1+) */
  assemblyComponents?: AssemblyComponent[];
  /** Cross-component interactions detected (Stage 1+) */
  assemblyInteractions?: AssemblyInteraction[];
  /** The fully assembled system prompt (Stage 1+) */
  assembledPrompt?: string;
  /** Total token estimate of the assembled prompt */
  assembledTokenEstimate?: number;
}
