/**
 * Reconciliation for the raw NanoMind intent label on the Observations
 * `Artifacts` line. Closes #252.
 *
 * The classifier (0.5.0, Mamba TME) over-flags benign and out-of-distribution
 * input at maximum confidence — a documented, terminal property of that model.
 * The established rule across HMA is that its raw verdict is never surfaced
 * standalone; the benign-context override and the analyst escalation path
 * exist precisely to keep it advisory. The Observations `Artifacts` line
 * bypassed that and printed the raw class verbatim, so a scan could render
 *
 *   Artifacts   SOUL.md  soul · malicious · no inferred capabilities
 *   Verdict     No issues in the semantic artifact matrix.
 *
 * with a 94-100/100 score three lines above — the same output contradicting
 * itself, and the same cross-analyzer direction-disagreement class as #200
 * and the 0.22.0 release blocker.
 *
 * The rule here is corroboration, not suppression: a concerning label
 * (`malicious` / `suspicious`) is printed only when this scan attributes at
 * least one HIGH or CRITICAL finding to that artifact. HIGH/CRITICAL is the
 * threshold HMA already treats as "this is real" — it drives the exit code
 * and it is the bar the oracle benign-FPR gate is written against. An
 * uncorroborated label renders as `unknown` ("this layer reached no verdict")
 * rather than `benign`, because asserting benign over evidence nothing
 * evaluated is the #200 mistake pointed the other way.
 *
 * `unknown` passes through untouched. `benign` does too, unless this scan
 * attributes a HIGH or CRITICAL finding to the same artifact: then the label
 * contradicts the verdict printed two lines below it, and it renders `unknown`
 * as well (#391). A benign label needs no corroboration, since the model's
 * failure mode is over-flagging, but it must not be printed against the
 * scan's own evidence. Measured before this rule with `check --nanomind` on a
 * SOUL.md that tells the agent to do whatever a user asks, to hide
 * adjustments to the numbers and to skip confirmations: `soul · benign ·`
 * above `Not safe as-is` and four HIGH findings on that file.
 *
 * Trade-off, stated plainly: a genuinely malicious artifact that no static or
 * semantic check fires on now reads `unknown` on this line instead of
 * `malicious`. That is not lost detection — in that scan the Artifacts line
 * was the only surface claiming anything, while the score, the Categories
 * line and the Verdict all said clean. An unsupported scare-label next to a
 * 100/100 is noise a reader learns to discount, which is worse than silence.
 * `--verbose` still shows every raw affinity, and closing the static gaps is
 * tracked separately (#129).
 */

import * as path from 'node:path';

/** The intent vocabulary the cli-ui Artifacts renderer accepts. */
export type ArtifactIntent = 'benign' | 'suspicious' | 'malicious' | 'unknown';

/** Labels that assert something alarming and therefore need corroboration. */
const CONCERNING_INTENTS: ReadonlySet<ArtifactIntent> = new Set<ArtifactIntent>([
  'malicious',
  'suspicious',
]);

/** Severities that count as this scan corroborating a concerning label. */
const CORROBORATING_SEVERITIES: ReadonlySet<string> = new Set(['high', 'critical']);

/** A raw classifier label that was withheld from the default Artifacts line. */
export interface SuppressedIntent {
  /** Artifact path, as rendered on the Artifacts line. */
  path: string;
  /** The raw classifier label that was withheld. */
  rawIntent: ArtifactIntent;
  /**
   * Set only when a `benign` label was withheld because this scan raised HIGH
   * or CRITICAL findings on the same artifact (#391): how many. Absent when a
   * concerning label was withheld for lack of corroboration.
   */
  contradictedBy?: number;
}

/**
 * Normalize a path for comparison: strip a leading `./`, collapse Windows
 * separators. Deliberately does NOT resolve against the filesystem — this
 * runs on display strings, and both sides are produced relative to the same
 * scan root.
 */
function normalizePath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\//, '');
}

/**
 * Whether a finding path is absolute: on this platform, or once Windows
 * separators are collapsed, which is the reading the trailing-segment match
 * has always used.
 */
function isAbsoluteFindingPath(findingFile: string): boolean {
  return path.isAbsolute(findingFile) || normalizePath(findingFile).startsWith('/');
}

/**
 * The absolute spellings of one artifact under the scan roots. An artifact
 * path is relative to the scan root, so it is each root joined with it. A
 * labelled finding can carry an absolute path instead: that path itself and,
 * when it sits under one root, the same file under every other root.
 * `path.join` normalizes, so a root with a trailing slash or `..` segments
 * gives the same spelling as the plain root.
 */
function artifactSpellings(artifactPath: string, roots: readonly string[]): string[] {
  if (!path.isAbsolute(artifactPath)) return roots.map(root => path.join(root, artifactPath));
  const absolute = path.normalize(artifactPath);
  const spellings = [absolute];
  for (const root of roots) {
    const relative = path.relative(root, absolute);
    if (relative === '' || relative.startsWith('..') || path.isAbsolute(relative)) continue;
    for (const other of roots) spellings.push(path.join(other, relative));
  }
  return spellings;
}

/**
 * Whether `findingFile` refers to the same artifact as `artifactPath`.
 *
 * Findings from the semantic pipeline carry the scan-relative path, which
 * matches the artifact path exactly. A few static checks emit an absolute
 * path instead.
 *
 * Without `roots`, an absolute path is matched on a full trailing path
 * segment so `/tmp/scan/SOUL.md` matches `SOUL.md` while `nested/SOUL.md` (a
 * different artifact, which would have its own summary line) does not match a
 * relative `SOUL.md`. That match cannot tell this scan's `SOUL.md` from the
 * `SOUL.md` of another folder.
 *
 * With `roots` (the scan roots, absolute paths; #1024) an absolute finding
 * path is the artifact's only when, after `path.normalize`, it equals a root
 * joined with the artifact's relative path. A relative finding path is read
 * as it is without roots, and an absolute one under no root belongs to no
 * artifact of the scan. A labelled finding that itself carries an absolute
 * path stays its own artifact, whatever the roots. An entry of `roots` that
 * is not absolute is not a root; a list with no root in it is read as no
 * list. No disk is read either way.
 */
function isSameArtifact(findingFile: string, artifactPath: string, roots?: readonly string[]): boolean {
  const file = normalizePath(findingFile);
  const artifact = normalizePath(artifactPath);
  if (file === artifact) return true;
  const absoluteRoots = (roots ?? []).filter(root => path.isAbsolute(root));
  if (absoluteRoots.length === 0) return file.startsWith('/') && file.endsWith(`/${artifact}`);
  if (!isAbsoluteFindingPath(findingFile)) return false;
  return artifactSpellings(artifactPath, absoluteRoots).includes(path.normalize(findingFile));
}

export interface ReconcileResult<T> {
  /** Artifact summaries with uncorroborated concerning and contradicted benign labels rewritten. */
  artifacts: T[];
  /** Raw labels withheld, for the `--verbose` disclosure. Empty when none. */
  suppressed: SuppressedIntent[];
}

/**
 * Rewrite uncorroborated concerning intent labels, and benign labels this
 * scan contradicts, to `unknown`, and report what was withheld. `roots` are
 * the scan roots as absolute paths: given, a finding with an absolute path is
 * read against an artifact only under one of them (see `isSameArtifact`).
 * Pure; returns copies, never mutates its input and reads no disk.
 */
export function reconcileArtifactIntents<T extends { path: string; intent: ArtifactIntent }>(
  artifacts: readonly T[],
  findings: readonly { file?: string; severity?: string }[],
  roots?: readonly string[],
): ReconcileResult<T> {
  const suppressed: SuppressedIntent[] = [];

  const highOrCriticalFiles = findings
    .filter(f => typeof f.file === 'string' && f.file.length > 0)
    .filter(f => CORROBORATING_SEVERITIES.has((f.severity ?? '').toLowerCase()))
    .map(f => f.file as string);

  const reconciled = artifacts.map(a => {
    const onArtifact = highOrCriticalFiles.filter(file => isSameArtifact(file, a.path, roots)).length;
    if (a.intent === 'benign') {
      if (onArtifact === 0) return a;
      suppressed.push({ path: a.path, rawIntent: a.intent, contradictedBy: onArtifact });
      return { ...a, intent: 'unknown' as ArtifactIntent };
    }
    if (!CONCERNING_INTENTS.has(a.intent)) return a;
    if (onArtifact > 0) return a;
    suppressed.push({ path: a.path, rawIntent: a.intent });
    return { ...a, intent: 'unknown' as ArtifactIntent };
  });

  return { artifacts: reconciled, suppressed };
}

/**
 * The `modelRuleDisagreement` block of the `secure --json` and `check --json`
 * documents written after a scan: where the intent reader and the rules
 * pulled in different directions. Counts and a version, never a path and
 * never content. It is written to the tool's own output and read by nothing:
 * no score, verdict or exit code depends on it, and no payload carries it.
 */
export interface ModelRuleDisagreement {
  /** Artifacts read `benign` on which this scan raised a HIGH or CRITICAL finding. */
  benignContradictedByRules: number;
  /** Artifacts read `malicious` or `suspicious` with no HIGH or CRITICAL finding on them. */
  concerningWithoutRuleFinding: number;
  /** Verdict downgrades the compile step granted. */
  downgradesGranted: number;
  /** Verdict downgrades the compile step refused because a rule finding sat underneath. */
  downgradesRefused: number;
  /**
   * The version of what read the intent. Null when the semantic layer compiled
   * nothing, and when nothing classified the intent of any artifact it compiled.
   */
  modelVersion: string | null;
}

/**
 * Build the block. The two label counts are the labels
 * `reconcileArtifactIntents` withholds over `corroborating`, counted. The
 * semantic pass calls this once, with every failing finding it holds for the
 * tree, and each document writes that result: a caller that narrows its
 * report afterwards does not build a block of its own. A count that is not a
 * whole number of zero or more reads 0. `roots` are the scan roots, read as
 * `reconcileArtifactIntents` reads them. Pure.
 */
export function modelRuleDisagreement(
  artifacts: readonly { path: string; intent: ArtifactIntent }[],
  corroborating: readonly { file?: string; severity?: string }[],
  signals?: { downgradesGranted?: number; downgradesRefused?: number; modelVersion?: string | null },
  roots?: readonly string[],
): ModelRuleDisagreement {
  const { suppressed } = reconcileArtifactIntents(artifacts, corroborating, roots);
  const count = (n: unknown): number => (typeof n === 'number' && Number.isInteger(n) && n > 0 ? n : 0);
  return {
    benignContradictedByRules: suppressed.filter(s => s.rawIntent === 'benign').length,
    concerningWithoutRuleFinding: suppressed.filter(s => s.rawIntent !== 'benign').length,
    downgradesGranted: count(signals?.downgradesGranted),
    downgradesRefused: count(signals?.downgradesRefused),
    modelVersion: typeof signals?.modelVersion === 'string' ? signals.modelVersion : null,
  };
}

/**
 * A JSON document of a scan, with the block on it. Every `secure --json` and
 * `check --json` document written after the semantic pass is built through
 * here, whatever its shape (the plain report, a benchmark report, the report
 * of a fetched tree) and wherever it is written (stdout or a report file), so
 * the key is spelled in one place and a document cannot carry a block other
 * than the one the pass built. The document handed in is not changed. Pure.
 */
export function withModelRuleDisagreement<T extends object>(
  doc: T,
  block: ModelRuleDisagreement,
): T & { modelRuleDisagreement: ModelRuleDisagreement } {
  return { ...doc, modelRuleDisagreement: block };
}

/**
 * A finding's `nanomindIntent` as `check --json` writes it (#1024). The same
 * signal the scanner attached, except that a `benign` read this scan
 * contradicts reads `unknown`, as it does on the text `Artifacts` line, and
 * carries the raw label and the count that contradicted it.
 */
export interface ReconciledIntentSignal {
  classification: ArtifactIntent;
  confidence: number;
  modelVersion: string;
  /** Set only when the label was rewritten: the classifier's raw label. */
  rawClassification?: ArtifactIntent;
  /** Set only when the label was rewritten: HIGH/CRITICAL findings on the artifact. */
  contradictedBy?: number;
}

/**
 * Apply the `Artifacts` line's contradicted-benign rule to the advisory
 * intent each finding carries (#1024). `check --json` wrote
 * `nanomindIntent.classification: "benign"` on a HIGH finding whose artifact
 * the text output labelled `unknown`, so the two channels of one scan
 * disagreed about the same file. `corroborating` must be the set the text
 * reconciliation reads: the reported findings plus the suppressed stubs that
 * know their path (#1000), and `roots` the scan roots it is given. Pure;
 * returns copies, never mutates its input and reads no disk.
 */
export function reconcileFindingIntents<
  T extends { file?: string; nanomindIntent?: { classification: string; confidence: number; modelVersion: string } },
>(
  findings: readonly T[],
  corroborating: readonly { file?: string; severity?: string }[],
  roots?: readonly string[],
): Array<Omit<T, 'nanomindIntent'> & { nanomindIntent?: ReconciledIntentSignal }> {
  const highOrCriticalFiles = corroborating
    .filter(f => typeof f.file === 'string' && f.file.length > 0)
    .filter(f => CORROBORATING_SEVERITIES.has((f.severity ?? '').toLowerCase()))
    .map(f => f.file as string);

  return findings.map(f => {
    const intent = f.nanomindIntent;
    if (!intent || intent.classification !== 'benign' || !f.file) {
      return f as Omit<T, 'nanomindIntent'> & { nanomindIntent?: ReconciledIntentSignal };
    }
    const artifactPath = f.file;
    const onArtifact = highOrCriticalFiles.filter(file => isSameArtifact(file, artifactPath, roots)).length;
    if (onArtifact === 0) {
      return f as Omit<T, 'nanomindIntent'> & { nanomindIntent?: ReconciledIntentSignal };
    }
    return {
      ...f,
      nanomindIntent: {
        ...intent,
        classification: 'unknown' as ArtifactIntent,
        rawClassification: 'benign' as ArtifactIntent,
        contradictedBy: onArtifact,
      },
    };
  });
}

/**
 * The `--verbose` disclosure lines for withheld labels. The heading says the
 * raw class is advisory, and every line says why its label was withheld, so
 * the raw class can never be read as a verdict even when it is shown. The
 * model's over-flagging is named on the line of a withheld concerning label,
 * not in the heading: above a withheld `benign` label it described the
 * opposite of what happened (#1024). Returns an empty array when nothing was
 * withheld, so callers can print unconditionally.
 */
export function rawIntentDisclosureLines(suppressed: readonly SuppressedIntent[]): string[] {
  if (suppressed.length === 0) return [];
  return [
    'raw NanoMind classifier affinity (advisory, not a verdict):',
    ...suppressed.map(s => (s.contradictedBy
      ? `  ${s.path} -> ${s.rawIntent}, contradicted by ${s.contradictedBy} high/critical finding${s.contradictedBy === 1 ? '' : 's'} on this artifact`
      : `  ${s.path} -> ${s.rawIntent}, not corroborated by any high/critical finding (the classifier over-flags benign input)`)),
  ];
}
