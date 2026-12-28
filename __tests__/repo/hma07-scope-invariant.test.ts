/**
 * HMA-07.AC5 — scope invariant for the static-scanner walk widening.
 *
 * HMA-07 widens `src/hardening/scanner.ts` and nothing else. Two neighbouring
 * areas are explicitly out of bounds and both are live work by other hands:
 *
 *   src/nanomind-core/**        HMA-06 is in the semantic compiler and its
 *                               scanner bridge; the semantic layer's own
 *                               `SKIP_DIRS` drop is a separate follow-up.
 *   src/hardening/tracked-fs.ts HMA-04's out-of-tree link confinement (#685),
 *                               which AC4 depends on being unedited.
 *
 * And the wider walk is not opt-in: no new CLI flag anywhere in the command
 * surface. A `--deep-skills` escape hatch would mean the default scan still
 * reports a false clean on `.claude/skills`, which is the whole defect.
 *
 * How each half is proved:
 *
 *   - The CLI-flag surface and the `tracked-fs.ts` byte digest are read from
 *     the working tree alone, so they hold in any checkout, origin/main fetched
 *     or not. The `tracked-fs.ts` digest is deliberately byte-level rather than
 *     "does the file exist": AC4 needs its exact bytes, and only its bytes can
 *     witness an edit.
 *   - Whether the diff touches an out-of-scope path is DERIVED from
 *     `git diff` against origin/main, not pinned to a frozen file count or tree
 *     hash. A frozen manifest of `src/nanomind-core/**` is the same
 *     re-baseline-by-hand hazard HMA-02 removed elsewhere: it was recorded as
 *     62 files against a tree that has 28, so it could never have passed. The
 *     diff reads the acceptance criterion directly, and it returns early in a
 *     clone that has no origin/main — which is why the always-on half above is
 *     not the diff.
 *
 * Retiring the guard is a SCOPE DECISION, not test maintenance. If a later
 * change legitimately edits `src/nanomind-core/**` or `tracked-fs.ts`, retire
 * this suite with that change rather than loosening it silently.
 *
 * SCOPE DECISION, taken with the deterministic-floor change (#688): that change
 * legitimately edits `src/nanomind-core/**`, so the two diff-derived scope
 * assertions are retired here, exactly as the paragraph above prescribes. They
 * were invariants of HMA-07's BRANCH lifetime, not of main: on main the diff
 * against origin/main is empty (vacuously green) and on any later feature
 * branch they re-assert HMA-07's scope against someone else's diff — while
 * skipping in CI clones that lack an origin/main ref, so the failure appears
 * only in local full-suite runs. The two always-on halves below (HMA-04's
 * tracked-fs byte digest, the frozen CLI-flag surface) survive unchanged; each
 * holds in any checkout and still witnesses the invariant it names.
 */
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import * as path from 'node:path';

const REPO_ROOT = path.resolve(__dirname, '..', '..');

/** Recorded at HMA-07 intake, against origin/main 957bb65. */
const TRACKED_FS_SHA256 = 'bf6566fa2dfab6877ebed88b67b0d28e518e013d2ca164d5640aa5c472586389';

/**
 * Long flags registered anywhere under `src/`, recorded at HMA-07 intake.
 *
 * SCOPE DECISION, taken with HMA-08 (the `pull-stubs` / `mark-stub` unit),
 * following the rule in the docblock above: that change legitimately adds four
 * flags, so they are recorded here rather than the assertion being retired.
 * Recording is the stronger option and it is available BECAUSE the invariant
 * HMA-07 needs is narrower than "no flag ever" — it is "the wider skills walk
 * is not opt-in". `--all` (pull-stubs, omits the `?status=` filter),
 * `--reason`, `--source-commit` and `--check-id` (mark-stub, the registry
 * write-back) are on two registry commands that never reach the scanner walk,
 * and two of them are refusal GATES rather than escape hatches. A flag that
 * did make the walk opt-in would still turn this red.
 *
 * SCOPE DECISION, taken with HMA-70 (`scan-text`), on the same rule: that
 * change legitimately adds one flag, `--as <surface>`, so it is recorded here.
 * `--as` is on a NEW command that takes one text and never walks a directory at
 * all — `scanTextForPayloads` reaches no filesystem — so it cannot make the
 * skills walk opt-in in either direction. It names where a text came from
 * (`pr-body`, `issue`, `comment`, `card`, `text`); it turns nothing off, and a
 * value outside the five is a usage error rather than a wider or narrower scan.
 *
 * SCOPE DECISION, taken with #537 (`secure --range <base>..<head>` and
 * `secure --staged`), on the same rule: that change adds two flags, recorded
 * here. Both choose WHICH trees `secure` scans (the base and head of a change,
 * materialized from git objects) and remove findings the base already holds;
 * neither narrows the walk over the tree it scans, and a tree-scan without them
 * is unchanged. A flag that did make the walk opt-in would still turn this red.
 *
 * SCOPE DECISION, taken with #536 (`secure --scan-history` and
 * `secure --since <ref>`), on the same rule: that change adds two flags,
 * recorded here. `--scan-history` ADDS a pass over the commits reachable from
 * any ref; `--since` bounds only that added pass. Neither narrows the walk over
 * the checked-out tree, and a scan without them is unchanged.
 *
 * SCOPE DECISION, taken with #989 (`create-skill --no-sign`), on the same rule:
 * that change adds one flag, recorded here. It leaves the SKILL.md that
 * `create-skill` writes unsigned; `create-skill` generates files and never
 * walks a directory for skills, so it cannot make the walk opt-in.
 *
 * SCOPE DECISION, taken with #1010 (`secure --include-dist`), on the same rule:
 * that change adds one flag, recorded here. It WIDENS the static walk into
 * `dist/`, which the default skips as build output generated from `src/`; it
 * narrows nothing, and it does not touch the skills walk this suite guards.
 * Unlike a `--deep-skills` hatch, the default no longer reports the skipped
 * directory as clean: `coverage.skippedDirectories` names every `dist/` the
 * walk left out, with its file count, and the text report prints it.
 *
 * SCOPE DECISION, taken with the triage seat (`secure --triage-notes <sha256>`),
 * on the same rule: that change adds one flag, recorded here. It ADDS an
 * advisory note beside each finding once the scan is over; it reads no file of
 * the scanned tree and does not touch the walk, so it cannot make the skills
 * walk opt-in.
 *
 * SCOPE DECISION, taken with the choice of deep-analysis provider
 * (`--llm-provider`, `--llm-base-url`, `--llm-model`, `--llm-key-variable`,
 * `--llm-context-tokens` on `secure` and `scan-soul`), on the same rule: that
 * change adds five flags, recorded here. They choose where `--deep` sends the
 * files it already sends, and how long a request to that provider may be;
 * they do not touch the walk or the files it reads, so they cannot make the
 * skills walk opt-in.
 */
const REGISTERED_LONG_FLAGS = [
  '--a2a-recipient', '--a2a-sender', '--all', '--analm', '--api-format', '--as', '--at',
  '--atx', '--audit', '--aws-account-id', '--aws-region', '--batch', '--benchmark',
  '--broker-socket', '--broker-token', '--category', '--check-id', '--ci', '--ci-publish',
  '--contribute', '--deep', '--delay', '--depth', '--directory', '--dry-run', '--explain',
  '--export-csv', '--export-training', '--fail-below', '--fail-on-gate',
  '--fail-on-vulnerable', '--fix', '--format', '--grant', '--grant-agent-id',
  '--header', '--ignore', '--include-dist', '--intensity', '--iterations', '--json', '--level',
  '--llm-base-url', '--llm-context-tokens', '--llm-key-variable', '--llm-model', '--llm-provider',
  '--local', '--mcp-tool', '--min-trust', '--model', '--name', '--nanomind',
  '--no-color', '--no-contribute', '--no-machine-posture', '--no-registry',
  '--no-scan', '--no-sign', '--offline', '--output', '--payload-file', '--ports', '--profile',
  '--publish', '--range', '--reason', '--registry-key', '--registry-report', '--registry-url',
  '--rescan', '--root', '--scan-depth', '--scan-history', '--scan-only', '--since',
  '--source-commit', '--staged',
  '--static-only', '--status', '--stop-on-success', '--surface', '--system-prompt',
  '--target-type', '--tier', '--timeout', '--tool', '--triage-notes', '--type', '--verbose',
  '--version', '--version-id', '--with-aim',
  // `detect --depth` / `detect --workspace` (0.33.0): the walk is on by default; these bound
  // it and force the list on a target that is itself a project. Not a `secure` flag.
  '--workspace',
];

function sha256(bytes: Buffer | string): string {
  return createHash('sha256').update(bytes).digest('hex');
}

function filesUnder(dir: string, acc: string[] = []): string[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) filesUnder(full, acc);
    else if (entry.isFile()) acc.push(full);
  }
  return acc;
}

/** Every `--long-flag` registered through a commander `.option(...)` under `src/`. */
function registeredLongFlags(): { flags: string[]; files: string[] } {
  const flags = new Set<string>();
  const files = new Set<string>();
  for (const full of filesUnder(path.join(REPO_ROOT, 'src'))) {
    if (!full.endsWith('.ts')) continue;
    const src = readFileSync(full, 'utf8');
    for (const call of src.matchAll(/\.option\(\s*[`'"]([^`'"]+)[`'"]/g)) {
      for (const flag of call[1].matchAll(/--[a-z0-9][a-z0-9-]*/g)) {
        flags.add(flag[0]);
        files.add(path.relative(REPO_ROOT, full).split(path.sep).join('/'));
      }
    }
  }
  return { flags: [...flags].sort(), files: [...files].sort() };
}

describe('HMA-07.AC5 scope invariant', () => {
  it('HMA-07.AC5 src/hardening/tracked-fs.ts is byte-identical to origin/main (HMA-04 confinement untouched)', () => {
    const file = path.join(REPO_ROOT, 'src', 'hardening', 'tracked-fs.ts');
    expect(statSync(file).isFile()).toBe(true);
    expect(sha256(readFileSync(file))).toBe(TRACKED_FS_SHA256);
  });

  it('HMA-07.AC5 no new CLI flag exists anywhere in the command surface (the wider walk is not opt-in)', () => {
    const { flags, files } = registeredLongFlags();
    expect(files).toEqual(['src/cli.ts']);
    expect(flags).toEqual(REGISTERED_LONG_FLAGS);
  });

  // The two diff-derived scope assertions (no nanomind-core/tracked-fs paths in
  // the diff; diff limited to scanner.ts/tests/fixtures/CHANGELOG) are RETIRED —
  // see the SCOPE DECISION paragraph in the file docblock. They asserted
  // HMA-07's branch scope against whatever checkout runs them, which is wrong
  // on every later branch that legitimately edits those areas.
});
