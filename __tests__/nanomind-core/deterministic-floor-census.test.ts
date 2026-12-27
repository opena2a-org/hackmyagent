/**
 * HMA-06.AC4 — the floor is not opt-in, and it did not spread.
 *
 * Two invariants, both measured over `src/` rather than asserted in prose.
 *
 * 1. NO NEW CLI FLAG. A deterministic floor that a caller can turn off is not a
 *    floor. `COMMAND_SURFACE` below is the complete set of option tokens
 *    registered anywhere under `src/`, captured from origin/main c2a9c2f before
 *    this change. Adding a flag — for this feature or any other — turns this
 *    red, and the diff has to say so.
 *
 * 2. THE CHANGE STAYED PUT. The worker container this task ran in has no git
 *    (`.git` points at an unmounted host path), so `git diff --stat origin/main`
 *    is not available as evidence. The census below is the substitute and is
 *    strictly stronger than a path list: it names the identifiers this change
 *    introduced and asserts that no source file outside the compiler, its
 *    bridge and the result type mentions any of them.
 */
import { describe, it, expect } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

const SRC = path.join(__dirname, '..', '..', 'src');

function sourceFiles(dir: string, acc: string[] = []): string[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) sourceFiles(full, acc);
    else if (entry.name.endsWith('.ts')) acc.push(full);
  }
  return acc;
}

/**
 * Every `-x` / `--flag` token registered through commander's
 * `.option` / `.requiredOption` / `.addOption` anywhere under `src/`, on
 * origin/main c2a9c2f. 88 tokens.
 *
 * HMA-08 adds four, deliberately, exactly as the assertion message below
 * prescribes: `--all` on `pull-stubs` (a request-shape switch that omits the
 * `?status=` filter) and `--reason`, `--source-commit`, `--check-id` on the
 * new `mark-stub` command. None of them touches the semantic layer, and none
 * is an opt-out of anything — `--source-commit` and `--reason` are GATES that
 * make a write-back refuse without them, which is the opposite direction to
 * the flag this invariant exists to forbid.
 *
 * HMA-70 adds one, on the same terms: `--as <surface>` on the new `scan-text`
 * command. It names where a text came from (`pr-body`, `issue`, `comment`,
 * `card`, `text`) and turns nothing off — `scan-text` takes one text and
 * touches no semantic layer, no deterministic floor and no scanner walk.
 *
 * #537 adds two: `--range <base>..<head>` and `--staged` on `secure`. They
 * choose which trees the scan runs over and drop findings the base tree
 * already has; the floor runs unchanged over both trees and neither flag turns
 * any part of it off.
 *
 * #536 adds two: `--scan-history` and `--since <ref>` on `secure`. The first
 * ADDS a pass over the commits reachable from any ref, reporting credentials
 * committed there; the second bounds that added pass to the commits not
 * reachable from `<ref>`. The tree scan and the floor run unchanged with or
 * without them, and neither turns any part of either off.
 *
 * #989 adds one: `--no-sign` on `create-skill`. It leaves the generated
 * SKILL.md unsigned instead of signing it; `create-skill` writes files and runs
 * no scan, so it reaches no semantic layer and no deterministic floor.
 *
 * #1010 adds one: `--include-dist` on `secure`. It WIDENS the static walk into
 * `dist/`, which the default skips as build output; it touches no semantic
 * layer and no deterministic floor, and turns nothing off.
 *
 * The triage seat adds one: `--triage-notes <sha256>` on `secure`. It ADDS an
 * advisory note beside each finding in the json and text reports, from the
 * triage model whose file has that sha256. It runs after the findings and the
 * score are final, changes neither, and turns no part of the floor off.
 *
 * The choice of deep-analysis provider adds five: `--llm-provider`,
 * `--llm-base-url`, `--llm-model`, `--llm-key-variable` and
 * `--llm-context-tokens` on `secure` and `scan-soul`. They choose where
 * `--deep` sends the files it already sends, and the last states the context
 * window a request to that provider is held to.
 * The floor runs on this machine before any of that, and none of them turns
 * any part of it off.
 */
const COMMAND_SURFACE = [
  '--a2a-recipient', '--a2a-sender', '--analm', '--api-format', '--at', '--atx',
  '--audit', '--aws-account-id', '--aws-region', '--batch', '--benchmark',
  '--broker-socket', '--broker-token', '--category', '--ci', '--ci-publish',
  '--all', '--check-id', '--reason', '--source-commit',        // HMA-08, see note below
  '--as',                                                      // HMA-70, see note above
  '--range', '--staged',                                       // #537, see note above
  '--scan-history', '--since',                                 // #536, see note above
  '--no-sign',                                                 // #989, see note above
  '--include-dist',                                            // #1010, see note above
  '--triage-notes',                                            // triage seat, see note above
  '--llm-provider', '--llm-base-url', '--llm-model', '--llm-key-variable', // provider choice, see note above
  '--llm-context-tokens',                                      // provider choice, see note above
  '--contribute', '--deep', '--delay', '--depth', '--directory', '--dry-run', '--explain',
  '--export-csv', '--export-training', '--fail-below', '--fail-on-gate',
  '--fail-on-vulnerable', '--fix', '--format', '--grant', '--grant-agent-id',
  '--header', '--ignore', '--intensity', '--iterations', '--json', '--level',
  '--local', '--mcp-tool', '--min-trust', '--model', '--name', '--nanomind',
  '--no-color', '--no-contribute', '--no-machine-posture', '--no-registry',
  '--no-scan', '--offline', '--oracle-dir', '--output', '--payload-file',
  '--ports', '--profile', '--publish', '--registry-key', '--registry-report',
  '--registry-url', '--rescan', '--root', '--scan-depth', '--scan-only',
  '--static-only', '--status', '--stop-on-success', '--surface',
  '--system-prompt', '--target-type', '--tier', '--timeout', '--tool', '--type',
  '--verbose', '--version', '--version-id', '--with-aim', '--workspace',
  '-H', '-b', '-c', '-d', '-f', '-i', '-l', '-n', '-o', '-p', '-t', '-v',
  // #741: -V is the version in any position (alias of --version); it turns nothing off.
  '-V',
];

/** Identifiers introduced by the deterministic floor. */
const FLOOR_IDENTIFIERS = [
  'deterministicFindings',
  'DeterministicFinding',
  'verdictAdjustments',
  'refusedAdjustments',
  'VerdictAdjustment',
  'applyDeterministicFloor',
  'enforceDeterministicSurfaceFloor',
  'deterministicRiskSurfaces',
  'NeuralVerdictSource',
  'DETERMINISTIC_EXFIL_CONFIDENCE',
  'detectContextualBenignSignals',
];

/** The only source files this change is allowed to touch. */
const ALLOWED = new Set([
  path.join('nanomind-core', 'compiler', 'semantic-compiler.ts'),
  path.join('nanomind-core', 'scanner-bridge.ts'),
  path.join('nanomind-core', 'types.ts'),
]);

describe('HMA-06.AC4 the floor is not opt-in and did not spread', () => {
  it('HMA-06.AC4 the command surface registers no new flag', () => {
    const found = new Set<string>();
    for (const file of sourceFiles(SRC)) {
      const text = readFileSync(file, 'utf-8');
      for (const match of text.matchAll(/\.(?:option|requiredOption|addOption)\(\s*['"`]([^'"`]+)['"`]/g)) {
        for (const token of match[1].split(/[,\s]+/)) {
          if (token.startsWith('-')) found.add(token.replace(/[<[].*/, ''));
        }
      }
    }
    const added = [...found].filter(f => !COMMAND_SURFACE.includes(f)).sort();
    const removed = COMMAND_SURFACE.filter(f => !found.has(f)).sort();

    expect(
      added,
      'the deterministic floor is not opt-in: no command may gain a flag that turns it off, '
        + 'and any other new flag has to be added to COMMAND_SURFACE deliberately',
    ).toEqual([]);
    expect(removed, 'a flag disappeared from the command surface').toEqual([]);
  });

  it('HMA-06.AC4 no source file outside the compiler, its bridge and the result type names the floor', () => {
    const strays: string[] = [];
    for (const file of sourceFiles(SRC)) {
      const relative = path.relative(SRC, file);
      if (ALLOWED.has(relative)) continue;
      const text = readFileSync(file, 'utf-8');
      for (const identifier of FLOOR_IDENTIFIERS) {
        if (text.includes(identifier)) strays.push(`${relative}: ${identifier}`);
      }
    }
    expect(
      strays,
      'the floor lives in the semantic compiler, its bridge and the result type. '
        + 'A mention anywhere else means the change spread beyond the contracted surface.',
    ).toEqual([]);
  });
});
