/**
 * The credential redaction boundary.
 *
 * RIDER B1: the boundary is `SecurityFinding` CONSTRUCTION — the last
 * construction before any channel, the first construction after every
 * derivation. `ASTFinding` and `SemanticFinding` stay raw in process because
 * line derivation reads them.
 *
 * It is at construction and not at serialization because `package.json` declares
 * 13 subpath exports: a library consumer receives `SecurityFinding` OBJECTS that
 * never touch a serializer, so a serialization boundary leaves the library
 * surface leaking by construction.
 *
 * C1 — line derivation completes BEFORE any redaction of finding text. That
 * ordering is structural here rather than asserted: `emitFinding` takes a draft
 * whose `line` is already resolved and never consults finding text to locate
 * anything, so there is no path on which redaction could run first.
 */

import type { Evidence, PositiveEvidence, AbsenceEvidence } from '../types/finding-evidence';
import {
  CREDENTIAL_REDACTION_MARKERS,
  redactDetectedCredentialShapesReporting,
  type ShapeId,
} from '../types/credential-format';
import type { SecurityFinding, SecurityFindingDraft } from './security-check';
import {
  MAX_REDACTION_INPUT_BYTES,
  redactSecretsForReportReporting,
} from '../nanomind-core/security/defense-in-depth';
import { FIX_LINES } from './fix-lines';
import { REPORTED_VALUE_IDENTITY, reportedValueIdentity } from './reported-value-identity';
import { maskUrlPasswords, sourceLineMaskingOf } from '../types/source-line-mask';

/**
 * Unforgeable witness that a finding passed the boundary.
 *
 * NOT exported, and that is the whole mechanism: a `unique symbol` declared in
 * this module cannot be named by any other module, so no code outside this file
 * can build a value of type `RedactedFinding`. `emitFinding` is therefore the
 * only constructor, enforced by the compiler rather than by review.
 */
declare const REDACTION_WITNESS: unique symbol;

/**
 * A `SecurityFinding` that has passed the redaction boundary (C10).
 *
 * The brand and the two runtime fields are complementary, which is why D3 ships
 * both: the brand catches an unwired site at COMPILE time and reaches the 13
 * subpath exports, where a consumer holds an object and no JSON field reaches
 * them at all; the fields catch at RUNTIME what a type cannot — a site that
 * satisfies the type by casting, and the honest reporting of a finding that was
 * never examined.
 */
export type RedactedFinding = SecurityFinding & {
  readonly [REDACTION_WITNESS]: true;
};

/**
 * The byte-carrying string fields of a finding.
 *
 * `rationale.plainEnglish` is handled separately below and is NOT optional
 * despite being absent from the settlement brief's field list (§3.2). That
 * omission is a hole, not a simplification: `finding-adapter.ts:87` assigns
 * `finding.rationale` to `message` and `:98` assigns THE SAME STRING to
 * `rationale.plainEnglish`, so redacting `message` alone leaves the identical
 * bytes on a second field of the same object.
 *
 * `notApplicable.subject`/`.reason` are excluded BY RULE, not oversight: the
 * field's contract (`security-check.ts`) makes them emitter literals — never
 * scanned bytes — and extending this walk to nested fields would add a parsing
 * surface for strings that carry no target bytes.
 */
const BYTE_CARRYING_FIELDS = [
  'name',
  'message',
  'description',
  'fix',
  'manualFix',
  'guidance',
  'fixMessage',
] as const satisfies readonly (keyof SecurityFindingDraft)[];

/**
 * The report boundary for one string: the shapes the registry pass removes,
 * read off the shape registry, then the report table's own rules.
 *
 * The registry pass is narrower than the detector in three places, each
 * stated at `redactDetectedCredentialShapesReporting`: it applies no rule for
 * `entropy-blob`; it matches the `sk-` and `sk_` vendor heads only where no
 * ASCII letter or digit comes right before them, unless the head is glued to
 * a token already being removed; and it matches the JWT only where no ASCII
 * letter or digit comes right before the token. A value of one of
 * those kinds that the detector reports, and that the report table does not
 * remove by its own rules, stays in the text this function returns. It is
 * removed by `redactForReportKnowing` below when the caller holds it as a
 * value a finding of the same scan reported as a credential.
 *
 * The registry pass runs FIRST. The report table removes several vendor
 * tokens at a fixed width, and once it has consumed a head, the rest of a
 * longer token no longer starts with one and nothing can find it. The size
 * gate runs before both: oversized content is withheld unread by the report
 * table, and the registry pass never sees it.
 *
 * Exported for the producers that compose finding text from scanned content
 * and redact it where they build it, so the row can say it was redacted.
 */
export function redactForReport(value: string): { text: string; shapes: ShapeId[] } {
  if (Buffer.byteLength(value, 'utf-8') > MAX_REDACTION_INPUT_BYTES) {
    return redactSecretsForReportReporting(value);
  }
  const detected = redactDetectedCredentialShapesReporting(value);
  const report = redactSecretsForReportReporting(detected.text);
  // Last, the password of any URL the two passes left, with the same masking
  // the structural detectors' evidence step applies to a source line. A
  // command a finding repeats (a `curl … | sh` in its message, fix or
  // evidence) can carry one under any scheme, and the report table's
  // connection-string rule reads four.
  const url = maskUrlPasswords(report.text);
  const shapes = new Set<ShapeId>([...detected.shapes, ...report.shapes]);
  if (url.masked) shapes.add('connection-string');
  return { text: url.text, shapes: [...shapes].sort() };
}

/**
 * What stands in for a value removed because a finding of the same scan
 * reported it as a credential, and the shape the removal is recorded under.
 * The value is known by its bytes, not by a shape of its own: whatever rule
 * found it, what is removed here is an anonymous run.
 */
const REPORTED_VALUE_SHAPE: ShapeId = 'entropy-blob';
const REPORTED_VALUE_MARKER = CREDENTIAL_REDACTION_MARKERS[REPORTED_VALUE_SHAPE];

/** How many characters of either end of a value identify a piece of it. */
const REPORTED_VALUE_PIECE_CHARS = 8;

/**
 * The distinct non-empty values, longest first: when one reported value is
 * part of another, the longer is replaced before the shorter can cut it.
 */
function orderedReportedValues(values: readonly string[]): string[] {
  return [...new Set(values.filter(v => typeof v === 'string' && v.length > 0))].sort(
    (a, b) => b.length - a.length || (a < b ? -1 : a > b ? 1 : 0),
  );
}

/** Replace every occurrence of each value, whatever stands on either side. */
function replaceReportedValues(text: string, ordered: readonly string[]): { text: string; replaced: boolean } {
  let out = text;
  for (const value of ordered) {
    if (out.includes(value)) out = out.split(value).join(REPORTED_VALUE_MARKER);
  }
  return { text: out, replaced: out !== text };
}

/**
 * `redactForReport`, and in addition every occurrence of each of `reported`:
 * the values a finding of the same scan reported as a credential. The shape
 * rules decide by what a value looks like and so leave an anonymous
 * high-entropy run in place; a value the scan itself reported needs no shape,
 * it is matched by its own bytes wherever it stands.
 *
 * The shape rules run first, on the text as written, so a value they already
 * remove keeps the marker and the shape it had. The reported values are then
 * replaced in what those rules left. One case needs the other order: a rule
 * that matched only part of a reported value leaves the rest of it beside its
 * marker, no longer equal to the whole. A piece is recognised by either end
 * of the value (`REPORTED_VALUE_PIECE_CHARS` characters of it) still being in
 * the text, and then the reported values are replaced first, in the original,
 * and the shape rules run on what is left. In both orders every occurrence of
 * a reported value is gone from the result.
 *
 * With no reported value in `value`, the result is `redactForReport`'s own.
 */
export function redactForReportKnowing(
  value: string,
  reported: readonly string[],
): { text: string; shapes: ShapeId[] } {
  const base = redactForReport(value);
  if (reported.length === 0) return base;
  const ordered = orderedReportedValues(reported);
  const present = ordered.filter(v => value.includes(v));
  if (present.length === 0) return base;

  const after = replaceReportedValues(base.text, present);
  const pieceLeft = present.some(v => {
    const n = Math.min(REPORTED_VALUE_PIECE_CHARS, v.length);
    return after.text.includes(v.slice(0, n)) || after.text.includes(v.slice(-n));
  });
  if (!pieceLeft) {
    const shapes = new Set<ShapeId>(base.shapes);
    if (after.replaced) shapes.add(REPORTED_VALUE_SHAPE);
    return { text: after.text, shapes: [...shapes].sort() };
  }

  const first = replaceReportedValues(value, present);
  const rest = redactForReport(first.text);
  const shapes = new Set<ShapeId>([...rest.shapes, REPORTED_VALUE_SHAPE]);
  return { text: rest.text, shapes: [...shapes].sort() };
}

/** Accumulates redaction outcomes across every field of one finding. */
class RedactionPass {
  private changed = false;
  private readonly shapes = new Set<ShapeId>();

  /**
   * `reported` holds the values a finding of the same scan reported as a
   * credential; each is removed from every string this pass reads.
   */
  constructor(private readonly reported: readonly string[] = []) {}

  /** Redact one string; undefined passes through so optional fields stay optional. */
  run<T extends string | undefined>(value: T): T {
    if (value === undefined) return value;
    const { text, shapes } = redactForReportKnowing(value, this.reported);
    if (text !== value) this.changed = true;
    for (const s of shapes) this.shapes.add(s);
    return text as T;
  }

  /**
   * Record that content was altered for safety without a rule having matched.
   *
   * The recursion backstop below uses this: it drops a subtree it declined to
   * walk, and a dropped subtree must never be reported as `'clean'`.
   */
  markChanged(): void {
    this.changed = true;
  }

  /**
   * Record content a producer masked before the draft reached the boundary,
   * with the shapes it named. The masked text is inert here (a marker matches
   * no rule), so without this the finding would read `'clean'` over a removal.
   */
  markMaskedUpstream(shapes: readonly ShapeId[]): void {
    this.changed = true;
    for (const s of shapes) this.shapes.add(s);
  }

  get status(): 'applied' | 'clean' {
    return this.changed ? 'applied' : 'clean';
  }

  /** Sorted and deduped, per the frozen field contract. */
  get resolvedShapes(): readonly ShapeId[] {
    return [...this.shapes].sort();
  }
}

/**
 * A list sub-field as the walker will treat it: the value if it really is an
 * array, otherwise empty.
 *
 * `?? []` is NOT sufficient here and that is the whole reason this exists. It
 * guards `null` and `undefined` only, so a producer that writes a STRING (or a
 * number, or a bare object) to `lines` or `expected` still reaches `.map`, and
 * `.map is not a function` throws out of `redactEvidence` exactly as the
 * missing-field crash did. A malformed evidence object must cost its own
 * finding's evidence, never the whole scan.
 */
function asArray<T>(value: unknown): T[] {
  return Array.isArray(value) ? (value as T[]) : [];
}

/** Walk the three `Evidence` variants, redacting every byte-carrying leaf. */
function redactEvidence(evidence: Evidence, pass: RedactionPass): Evidence {
  // Every sub-field read below is optional-chained, and that is not defensive
  // habit. `Evidence` describes what a well-formed producer writes; it does not
  // constrain what actually arrives, because `ScanOptions.semanticPass` is a
  // PUBLIC hook and its output reaches here untyped at runtime. A malformed
  // shape used to throw out of `redactEvidence`, and `scan()`'s return has no
  // try/catch around it, so one bad evidence object aborted the entire scan —
  // a crash introduced by the boundary, on input that was previously inert.
  switch (evidence.kind) {
    case 'positive':
      return {
        kind: 'positive',
        lines: asArray<PositiveEvidence['lines'][number]>(evidence.lines).map(l => ({
          n: l?.n,
          content: pass.run(l?.content),
          why: pass.run(l?.why),
        })) as PositiveEvidence['lines'],
      };
    case 'absence':
      return {
        kind: 'absence',
        observed: {
          lines: asArray<AbsenceEvidence['observed']['lines'][number]>(evidence.observed?.lines).map(l => ({
            n: l?.n,
            content: pass.run(l?.content),
          })) as AbsenceEvidence['observed']['lines'],
          summary: pass.run(evidence.observed?.summary),
        },
        // `rationale` here is the constraint's rationale — prose the CHECK
        // wrote about a missing defense, never bytes read out of the artifact.
        // Redacted anyway: a rule that exempts a field by provenance is a rule
        // an attacker can aim at, and the cost of redacting our own prose is a
        // mangled token in text nobody templates a credential into.
        expected: asArray<AbsenceEvidence['expected'][number]>(evidence.expected).map(e => ({
          constraint: e?.constraint,
          rationale: pass.run(e?.rationale),
        })) as AbsenceEvidence['expected'],
      };
    case 'mixed':
      return {
        kind: 'mixed',
        positive: {
          lines: asArray<PositiveEvidence['lines'][number]>(evidence.positive?.lines).map(l => ({
            n: l?.n,
            content: pass.run(l?.content),
            why: pass.run(l?.why),
          })) as PositiveEvidence['lines'],
        },
        absence: {
          observed: {
            lines: asArray<AbsenceEvidence['observed']['lines'][number]>(evidence.absence?.observed?.lines).map(l => ({
              n: l?.n,
              content: pass.run(l?.content),
            })) as AbsenceEvidence['observed']['lines'],
            summary: pass.run(evidence.absence?.observed?.summary),
          },
          expected: asArray<AbsenceEvidence['expected'][number]>(evidence.absence?.expected).map(e => ({
            constraint: e?.constraint,
            rationale: pass.run(e?.rationale),
          })) as AbsenceEvidence['expected'],
        },
      };
    default:
      // An unrecognised `kind` FAILS CLOSED.
      //
      // Returning `undefined` — which is what a `switch` with no `default` does
      // — failed open in both directions at once: it silently DELETED the
      // evidence, and because no rule had matched, the finding then reported
      // `redactionStatus: 'clean'` over the deletion. Losing evidence and
      // claiming cleanliness are each worse than the leak this boundary exists
      // to close.
      //
      // `redactDetails` is the right fallback precisely because it assumes no
      // shape: it rebuilds the object key by key, so the discriminant and every
      // other field survive, and it redacts every string leaf at any depth. A
      // variant added to `Evidence` later is therefore redacted from the day it
      // exists rather than from the day someone remembers to add a case here.
      return redactDetails(evidence, pass) as Evidence;
  }
}

/**
 * `details` is `Record<string, unknown>` — an open bag, so it cannot be walked
 * by a field list. Every string leaf is redacted at any depth.
 *
 * Open-bag totality matters more here than anywhere else: `details.evidence` is
 * one of the four measured JSON leak paths, and the next producer to put a
 * credential in `details` will not think to add it to a list.
 */
/** A `{}`-shaped object: safe to rebuild key by key without losing structure. */
function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (v === null || typeof v !== 'object') return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

/**
 * What replaces a container the walk declines to descend into.
 *
 * A placeholder rather than the value itself: returning the container verbatim
 * is what made the previous depth cap a leak path, because every string inside
 * it was published without ever being offered to the redactor.
 */
const CYCLE_PLACEHOLDER = '[CYCLE]';
const UNWALKED_PLACEHOLDER = '[REDACTED_UNWALKED]';

/**
 * A depth no honest `details` bag reaches, so this never fires on real data.
 *
 * It is not the cycle guard — `ancestors` is. It is a stack backstop, and it
 * exists because unbounded recursion inside `emitFinding` would throw a
 * `RangeError` from `scan()`'s return, which is the same crash-the-whole-scan
 * failure mode as the malformed-evidence defect two functions up.
 */
const MAX_DETAILS_DEPTH = 200;

function redactDetails(
  value: unknown,
  pass: RedactionPass,
  ancestors: WeakSet<object> = new WeakSet(),
  depth = 0,
): unknown {
  // A string is redacted at ANY depth, and it is checked FIRST so that no
  // guard below can return a string verbatim.
  if (typeof value === 'string') return pass.run(value);

  const isContainer = Array.isArray(value) || isPlainObject(value);
  if (isContainer) {
    const container = value as object;
    // The real cycle guard: membership of the CURRENT PATH, not of everything
    // ever seen. A visited-set would replace a legitimately shared sibling
    // reference with a placeholder, which is silent data loss on a DAG; only an
    // ancestor repeating is a cycle.
    if (ancestors.has(container)) {
      // No bytes are lost: the ancestor this points back at was already walked
      // and every string under it was already offered to the redactor.
      return CYCLE_PLACEHOLDER;
    }
    if (depth >= MAX_DETAILS_DEPTH) {
      // Declining to walk is a modification, and the status must say so. This
      // is the line that stops a deep bag from reporting `'clean'` over content
      // the boundary never examined.
      pass.markChanged();
      return UNWALKED_PLACEHOLDER;
    }

    ancestors.add(container);
    try {
      if (Array.isArray(value)) {
        return value.map(v => redactDetails(v, pass, ancestors, depth + 1));
      }
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        out[k] = redactDetails(v, pass, ancestors, depth + 1);
      }
      return out;
    } finally {
      // Leaving the path. Without this the set would behave as a visited-set
      // and collapse shared references, per the note above.
      ancestors.delete(container);
    }
  }
  // Non-plain objects (`Date`, `Map`, `Set`, class instances) are returned
  // UNCHANGED rather than rebuilt. Rebuilding them from `Object.entries` is
  // silent data loss — that yields `[]` for all three, so a `Date` in `details`
  // would serialize as `{}` where it previously became an ISO string.
  //
  // Measured: nothing in the tree puts a non-plain object in `details` today, so
  // this is a guard against a future producer, not a live path. If one is added
  // and it can carry credential bytes, it needs handling HERE — passing through
  // is safe only while the class carries no body text.
  return value;
}

/**
 * Run the redaction boundary over one draft and stamp the two always-present
 * fields.
 *
 * Returns a NEW object; the draft is never mutated, so a caller holding the
 * draft for its own bookkeeping does not observe redaction applied under it.
 */
export function emitFinding(draft: SecurityFindingDraft): RedactedFinding {
  return emitThroughBoundary(draft, []);
}

/**
 * `emitFinding` for a caller that holds the values findings of the same scan
 * reported as credentials. Each occurrence of one, in any field the boundary
 * walks, is replaced by a marker, and a finding that held one leaves with
 * `redactionStatus: 'applied'`. It also takes a finding that already crossed
 * the boundary: text already redacted is unchanged by a second pass, and an
 * earlier `'applied'` is kept.
 *
 * The marker is the same for every value, so a finding whose message held one
 * also leaves with a digest of the values it held under
 * `REPORTED_VALUE_IDENTITY`, which keeps it apart from the same finding over
 * another value (see `./reported-value-identity`).
 */
export function emitFindingKnowing(
  draft: SecurityFindingDraft,
  reportedCredentialValues: readonly string[],
): RedactedFinding {
  return emitThroughBoundary(draft, reportedCredentialValues);
}

function emitThroughBoundary(
  draft: SecurityFindingDraft,
  reportedCredentialValues: readonly string[],
): RedactedFinding {
  const pass = new RedactionPass(reportedCredentialValues);

  // A value that has ALREADY crossed the boundary can arrive here: several
  // producers are public exports (`scanAssembly` at `src/index.ts:47`) and must
  // emit for their library consumers, and their output is then rebuilt by an
  // internal caller further down.
  //
  // Redaction is idempotent on TEXT — a marker matches no rule — but NOT on the
  // status: a second pass finds nothing to change and would conclude `'clean'`
  // for a finding that really was redacted, downgrading an honest `'applied'`
  // into a false assertion of cleanliness. Applied is therefore absorbing, and
  // shapes accumulate across passes.
  //
  // Read off the runtime value rather than the type: `SecurityFindingDraft`
  // omits these fields, but structural typing lets a full `SecurityFinding` be
  // passed as one, so the type cannot see what is actually there.
  const prior = draft as Partial<SecurityFinding>;
  const priorApplied = prior.redactionStatus === 'applied';
  const priorShapes: readonly ShapeId[] = prior.redactedShapes ?? [];

  const emitted: Record<string, unknown> = { ...draft };
  for (const field of BYTE_CARRYING_FIELDS) {
    const value = draft[field];
    if (typeof value === 'string') emitted[field] = pass.run(value);
  }

  // #367 — `FIX_LINES` is `fix` as the lines its producer authored. It is a
  // string[] under a symbol key, so the string-typed walk above steps over it,
  // and a field the walk steps over is a field that ships raw: it is walked
  // here, element by element, through the same pass. It crosses only while it
  // still describes `fix` — a pair that disagrees (a `fix` rewritten after
  // composition) leaves without its structure, because structure the text does
  // not have is a forged line boundary the moment a renderer prints it.
  //
  // Agreement is checked on BOTH sides of the pass. A secret that spans a part
  // boundary matches the joined string and none of the elements, so the parts
  // can agree with the draft's `fix` while the redacted parts disagree with the
  // redacted `fix` — and an element carrying the secret would leave under a
  // redacted string. The key is a global-registry symbol any in-process module
  // can write, so a value that is not a string array is dropped, not walked
  // (the pass would throw on it, and a scan must not die on a malformed
  // remediation). The spread above already copied the key; this settles it.
  const lines = draft[FIX_LINES];
  const carrier = emitted as { [FIX_LINES]?: readonly string[] };
  if (lines !== undefined) {
    const wellFormed = Array.isArray(lines) && lines.every((line) => typeof line === 'string');
    const redacted = wellFormed ? lines.map((line) => pass.run(line)) : undefined;
    if (redacted && lines.join('\n') === draft.fix && redacted.join('\n') === emitted.fix) {
      carrier[FIX_LINES] = redacted;
    } else {
      delete carrier[FIX_LINES];
    }
  }

  if (draft.evidence !== undefined) {
    // The structural detectors record a source line through one step
    // (`semantic/structural/evidence.ts`), which masks it before it gets here
    // and says what it masked on the evidence object. The status is derived
    // from that record, never from the masked text.
    const masking = sourceLineMaskingOf(draft.evidence);
    if (masking) pass.markMaskedUpstream(masking.shapes);
    emitted.evidence = redactEvidence(draft.evidence, pass);
  }
  if (draft.rationale !== undefined) {
    emitted.rationale = { plainEnglish: pass.run(draft.rationale.plainEnglish) };
  }
  if (draft.details !== undefined) {
    emitted.details = redactDetails(draft.details, pass) as Record<string, unknown>;
  }

  // The marker that replaces a reported value is the same for every value, so
  // two findings that differed only in the value now carry one message. What
  // the message held is recorded beside it, as a digest no value can be read
  // back from, for the consumer that identifies a finding by its message
  // (`classifyAgainstBase`). The spread above copied a digest from an earlier
  // crossing; this settles it.
  const identityCarrier = emitted as { [REPORTED_VALUE_IDENTITY]?: string };
  const identity = reportedValueIdentity(
    typeof draft.message === 'string' ? draft.message : undefined,
    reportedCredentialValues,
    (draft as { readonly [REPORTED_VALUE_IDENTITY]?: unknown })[REPORTED_VALUE_IDENTITY] as string | undefined,
  );
  if (identity !== undefined) identityCarrier[REPORTED_VALUE_IDENTITY] = identity;
  else delete identityCarrier[REPORTED_VALUE_IDENTITY];

  emitted.redactionStatus = priorApplied ? 'applied' : pass.status;
  emitted.redactedShapes = [
    ...new Set([...priorShapes, ...pass.resolvedShapes]),
  ].sort();

  // The one cast that produces the brand. It is confined to this line, which is
  // why the symbol is not exported.
  return emitted as unknown as RedactedFinding;
}

/** Array form. Same boundary, per element. */
export function emitFindings(
  drafts: readonly SecurityFindingDraft[],
): RedactedFinding[] {
  return drafts.map(emitFinding);
}

/**
 * Re-emit an already-emitted finding with normalizing overrides, without the
 * rebuild being able to drop or downgrade the two redaction fields.
 *
 * The parameter types are the first mechanism: `prior` is a full
 * `SecurityFinding`, on which both redaction fields are REQUIRED — a stripped
 * bag does not typecheck — and `overrides` is `Omit`-typed so a LITERAL
 * override bag cannot name either redaction field. The type alone is NOT
 * sufficient (excess-property checks do not apply to widened variables), so
 * the body also discards the two keys at runtime; the only source for them is
 * the prior value, which the absorbing-applied merge in `emitFinding` then
 * honours.
 *
 * HISTORY, kept because a reversed rationale left implicit is a hazard: a
 * `reemitFinding` wrapper was written here once before and DELETED before it
 * shipped — that version was a zero-caller alias with `emitFinding`'s own
 * signature, and an exported function with no callers is read as a guarantee
 * (the settlement brief §3.5 records `redactSecretsForNanoMind` as the cost of
 * keeping one). This version differs on both counts: it has a production
 * caller (the `check` text-path re-map in `cli.ts`), and its narrower types ARE
 * the guarantee — defect (13) of the hardening unit was a named-field rebuild
 * at that call site downgrading an honest `'applied'` to `'clean'`, invisible
 * to grep because a stripped draft is indistinguishable from a fresh one.
 *
 * LIMIT, stated: nothing forces a future rebuild site through this function. A
 * hand-enumerated rebuild fed to `emitFinding` still typechecks and still
 * downgrades. This narrows the class; `assertRedactionProvenance` below and
 * the publish-boundary tests are the runtime residue-catcher for launders, and
 * the value-level downgrade remains catchable only at its call site.
 */
export function reemitFinding(
  prior: SecurityFinding,
  overrides?: Partial<Omit<SecurityFinding, 'redactionStatus' | 'redactedShapes'>>,
): RedactedFinding {
  // The `Omit` guards LITERAL override bags only — TypeScript's excess-property
  // check does not apply to a widened variable, so a bag that happens to carry
  // `redactionStatus: 'clean'` typechecks, reaches the spread, and downgrades a
  // prior `'applied'` (adversarial review 2026-08-21, F1). Discard the two keys
  // at runtime so the only source for them is `prior`, whatever the caller holds.
  const { redactionStatus: _smuggledStatus, redactedShapes: _smuggledShapes, ...safeOverrides } =
    (overrides ?? {}) as Record<string, unknown>;
  return emitFinding({ ...prior, ...safeOverrides } as SecurityFindingDraft);
}

// Compile-time pin for the property the `Omit` buys (tsc does not check
// `__tests__/`, so this lives here where the build enforces it): the override
// bag must not admit either redaction field.
type _OverrideBag = NonNullable<Parameters<typeof reemitFinding>[1]>;
type _OverridesCannotCarryStatus = 'redactionStatus' extends keyof _OverrideBag ? never : true;
type _OverridesCannotCarryShapes = 'redactedShapes' extends keyof _OverrideBag ? never : true;
const _overridesCannotCarryStatus: _OverridesCannotCarryStatus = true;
const _overridesCannotCarryShapes: _OverridesCannotCarryShapes = true;
void _overridesCannotCarryStatus;
void _overridesCannotCarryShapes;

/**
 * Thrown by `assertRedactionProvenance` when a finding-shaped value reaches a
 * publish boundary without redaction provenance. Carries NO byte-carrying
 * content — the whole point is that the value's text may hold an unredacted
 * credential, so the error names the channel, the checkId and the offending
 * field, never the finding's text.
 */
export class RedactionProvenanceError extends Error {
  constructor(
    public readonly channel: string,
    public readonly checkId: string,
    public readonly defect: string,
  ) {
    super(
      `hackmyagent internal defect: finding "${checkId}" reached publish channel ` +
      `"${channel}" ${defect}. This finding was constructed outside the redaction ` +
      `boundary and its text may contain unredacted credentials, so it was NOT ` +
      `published. Please report this at ` +
      `https://github.com/opena2a-org/hackmyagent/issues`,
    );
    this.name = 'RedactionProvenanceError';
  }
}

/**
 * Re-throw a redaction-provenance failure out of a catch that exists to
 * swallow something else.
 *
 * Every registry publish path wraps its call in `try/catch` because a network
 * failure must not kill a local scan — correct, and it also caught the
 * provenance abort, which is the one error in there that is OUR defect rather
 * than the network's.
 *
 * Precisely what went wrong is worth stating, because a first version of this
 * comment overstated it: the message was NOT lost. Those catches print
 * "Failed to publish to registry: <msg>" or put it on `publishStatus.error`,
 * so the text reached the user. What they did was MISLABEL it — an internal
 * laundering defect rendered as a network failure, on a path that then
 * continues and exits normally. A reader who sees "failed to publish" checks
 * their connectivity, not their code.
 *
 * Call this FIRST in any catch that wraps a publish boundary. An internal
 * invariant is not a registry error.
 */
export function rethrowIfRedactionProvenance(err: unknown): void {
  if (err instanceof RedactionProvenanceError) throw err;
}

/** The reader's shape predicate: what counts as a finding at a boundary. */
function isFindingShaped(v: Record<string, unknown>): boolean {
  // The predicate is the exemption mechanism — identity-only projections
  // (`coverage.suppressedFailures`, `summarizeSuppressed` rows) carry no
  // `passed`, so they are exempt BY SHAPE. Never exempt a site by allowlist: a
  // shape exemption is earned by what the value carries, and a projection that
  // grows a byte-carrying field revokes its own exemption automatically.
  //
  // #552 — the `expandSuppressed` stubs DO carry `passed` and `name`, so they
  // match; they are built through `emitFinding` and carry the stamp instead.
  // A projection that gains `passed` takes that route, never an exemption.
  //
  // The last clause reads `BYTE_CARRYING_FIELDS` rather than naming `message`
  // and `description`: those two were an under-count. `toASSF` renders
  // `f.message || f.name || f.checkId` over a local finding type whose
  // `message` is OPTIONAL and which has no `description` at all, so a
  // message-less finding would have shipped its `name` — a byte-carrying field
  // — while failing a two-field predicate and being skipped unexamined
  // (adversarial review 2026-08-21). Deriving the clause from the same list the
  // redactor walks means a field added there is covered here the day it exists.
  return (
    typeof v.checkId === 'string' &&
    typeof v.severity === 'string' &&
    typeof v.passed === 'boolean' &&
    BYTE_CARRYING_FIELDS.some(f => typeof v[f] === 'string')
  );
}

/**
 * The publish-boundary reader (defect (10) of the hardening unit): the runtime
 * read that the `redactionStatus` contract promised and nothing implemented.
 *
 * Walks a payload about to leave the process and THROWS if any finding-shaped
 * value lacks redaction provenance: `redactionStatus` missing or outside
 * {'applied','clean'}, or `redactedShapes` not an array. `'unverified'` is
 * REJECTED at publish by ruling (2026-08-21): it may exist on a
 * value in process, it may never cross a publish boundary.
 *
 * Fail-mode is THROW, in every environment — no CI/production fork, and
 * deliberately no flag or env var to soften it (that would be a gate bypass).
 * A laundered finding's text may carry unredacted credentials; publishing it in
 * any annotated form is fail-open for a tool whose users chose it for exactly
 * this guarantee. Untrusted-INPUT malformation is handled upstream by
 * `emitFinding` per finding; this reader fires only on our own unwired
 * producer.
 *
 * A throw is not always an abort, and the difference is a caller's, not this
 * function's. Registry publish paths and the MCP handler wrap their calls in
 * `try/catch` so a network failure cannot kill a local scan; those catches call
 * `rethrowIfRedactionProvenance` (publish) or surface the message as a tool
 * error (MCP), so the SIGNAL always survives even where the process does not
 * abort. What is invariant everywhere is that the bytes never leave: this read
 * runs before the write or the request.
 *
 * The walk is iterative (no recursion depth to overflow), cycle-safe, and has
 * NO depth cap — a walker that silently skips containers re-enacts defect (1),
 * publishing content nothing examined. Read-only on the healthy path.
 */
export function assertRedactionProvenance(payload: unknown, channel: string): void {
  const seen = new WeakSet<object>();
  const stack: unknown[] = [payload];
  while (stack.length > 0) {
    const value = stack.pop();
    if (Array.isArray(value)) {
      if (seen.has(value)) continue;
      seen.add(value);
      for (const item of value) stack.push(item);
      continue;
    }
    if (isPlainObject(value)) {
      if (seen.has(value)) continue;
      seen.add(value);
      if (isFindingShaped(value)) {
        const checkId = String(value.checkId);
        const status = value.redactionStatus;
        if (status !== 'applied' && status !== 'clean') {
          throw new RedactionProvenanceError(
            channel,
            checkId,
            status === undefined
              ? 'with no redactionStatus'
              : `with redactionStatus ${JSON.stringify(status)}`,
          );
        }
        if (!Array.isArray(value.redactedShapes)) {
          throw new RedactionProvenanceError(channel, checkId, 'with no redactedShapes array');
        }
      }
      for (const v of Object.values(value)) stack.push(v);
    }
    // Strings, numbers, non-plain objects: nothing to read. KNOWN RESIDUE
    // (adversarial review 2026-08-21, F5): a non-plain container is skipped
    // here, and while a bare Map/Set serializes as `{}`, an object with a
    // `toJSON()` serializes FULLY — so a producer that put finding text
    // behind `toJSON` would cross this reader unexamined. No producer in the
    // tree constructs such a value on any findings channel today (analyst
    // responses are JSON-parsed daemon output; `Date` fields carry no text);
    // if one appears, it needs handling HERE before it ships.
  }
}

/**
 * Redact an untyped bag that is about to ride a publish channel OUTSIDE any
 * `SecurityFinding` (the analyst advisory channel is the production caller).
 *
 * Ruled 2026-08-21: the analyst channel's "input is already redacted"
 * property was prose-only — one upstream edit away from a silent leak path.
 * This walk makes it structural: every string leaf at any depth is offered to
 * the redactor, exactly as `details` is inside `emitFinding`. The pass's
 * status/shapes are deliberately discarded — the bag is not a finding and has
 * no provenance fields; the guarantee bought here is byte-level only.
 */
export function redactOpenBagForPublish(value: unknown): unknown {
  return redactDetails(value, new RedactionPass());
}
