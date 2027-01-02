/**
 * `check --json` ends with exit code 1 when its own document says the risk is
 * high or critical, as the same run without `--json` does.
 *
 * Before:
 *  1. `check @malicious/bad-skill --offline --json` wrote a document with
 *     `risk: critical` and ended with exit code 0; the same run without
 *     `--json` printed CRITICAL RISK and ended with 1.
 *  2. `check skill:<name> --json` and `check mcp:<name> --json` enter the same
 *     lookup when the Registry has no narrative for the name, and ended with 0
 *     the same way.
 *  3. In src/cli.ts the lookup of a skill identifier wrote its `--json`
 *     document and returned above the step that sets the exit code, so only
 *     the text channel reached that step. The five scan routes of `check`
 *     settle the exit code above the output branch; this route now does too.
 *
 * `@malicious/bad-skill` is the one name the built-in list of
 * src/checker/check-skill.ts holds. Every run has `--offline`, which skips the
 * Registry and the DNS lookup, and a PATH-injected `npm` stand-in that answers
 * `pack` with npm's E404 lines and hands every other subcommand to the real
 * npm, so no run touches the network. The stand-in writes each call to a
 * marker file, and a cell reads from it that the stand-in served the download.
 * The `skill:` and `mcp:` cells ask the Registry first whatever the flags, so
 * they point REGISTRY_URL at a port nothing listens on.
 *
 * RED-ON-BASE cells fail on the 2e163def577c build; PIN cells pass on both.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import * as path from 'node:path';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { closedPortUrl } from '../helpers/hma08-stub-registry';
import { tempDir } from '../helpers/temp-dir';

const CLI_SRC = path.resolve(__dirname, '..', '..', 'src', 'cli.ts');

const REVOKED_NAME = '@malicious/bad-skill';
const REVOKED_REASON = 'Skill has been revoked for security reasons';
const SCOPED_MISS = '@opena2a-fixture-nonexistent-761/skill-do-not-publish';
const BARE_MISS = 'totally-nonexistent-pkg-xyz789';
const NOT_AN_IDENTIFIER = 'definitely@@not@@a@@skill';
const RISK_BAND = /\b(LOW|MEDIUM|HIGH|CRITICAL) RISK\b/g;

let stubDir = '';
let markerFile = '';
let deadRegistry = '';
let cleanTarget = '';

beforeAll(async () => {
  // This suite spawns the built CLI: a missing or stale build fails it.
  assertDistFresh();
  const found = spawnSync('sh', ['-c', 'command -v npm'], { encoding: 'utf8' });
  const realNpm = (found.stdout || '').trim();
  if (realNpm.length === 0) throw new Error('npm is not on PATH: the stand-in hands every call but `pack` to it');

  stubDir = tempDir('hma-npm-shim-check-json-exit-');
  markerFile = path.join(stubDir, 'invocations.log');
  writeFileSync(
    path.join(stubDir, 'npm'),
    `#!/bin/sh
printf '%s\\n' "$*" >> "$HMA_TEST_NPM_SHIM_MARKER"
if [ "$1" = "pack" ]; then
  name="$2"
  cat >&2 <<EOF
npm error code E404
npm error 404 Not Found - GET https://registry.npmjs.org/$name - Not found
npm error 404
npm error 404  '$name@*' is not in this registry.
EOF
  exit 1
fi
exec ${realNpm} "$@"
`,
    { mode: 0o755 },
  );

  deadRegistry = await closedPortUrl();

  // A folder the static suite of `check <dir>` reports nothing on: the
  // patterns GIT-002 requires and the lock file DEP-001 requires.
  cleanTarget = path.join(tempDir('hma-check-json-exit-clean-'), 'clean');
  mkdirSync(cleanTarget);
  writeFileSync(path.join(cleanTarget, 'README.md'), '# nothing to see here\n');
  writeFileSync(path.join(cleanTarget, '.gitignore'), '.env\nsecrets.json\n*.pem\n*.key\n');
  writeFileSync(path.join(cleanTarget, 'package-lock.json'), '{ "lockfileVersion": 3 }\n');
});

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
  /** The `pack` calls the stand-in answered in this run, one line each. */
  packs: string[];
}

/**
 * One run of the built CLI with the stand-in first on PATH, a HOME of its own
 * and usage telemetry off. `registryUrl` is set for the `skill:` and `mcp:`
 * cells only. The lookup arms a 10 second timer, so a run may take that long;
 * a run the 30 second limit ends is an error, not a result.
 */
function run(args: string[], registryUrl?: string): Run {
  writeFileSync(markerFile, '');
  const res = spawnSync(process.execPath, [BUILT_CLI, ...args], {
    encoding: 'utf8',
    timeout: 30_000,
    env: {
      ...process.env,
      NO_COLOR: '1',
      HOME: tempDir('hma-home-check-json-exit-'),
      PATH: `${stubDir}${path.delimiter}${process.env.PATH ?? ''}`,
      HMA_TEST_NPM_SHIM_MARKER: markerFile,
      ...(registryUrl === undefined ? {} : { REGISTRY_URL: registryUrl }),
      OPENA2A_TELEMETRY: 'off',
    },
  });
  if (res.error) throw res.error;
  const packs = readFileSync(markerFile, 'utf8').split('\n').filter((line) => line.startsWith('pack '));
  return { status: res.status, stdout: res.stdout ?? '', stderr: res.stderr ?? '', packs };
}

/** Non-vacuity: the stand-in, not the real npm, answered the download of `name`, once. */
function expectStandInServed(r: Run, name: string): void {
  expect(r.packs, r.stderr).toHaveLength(1);
  expect(r.packs[0].startsWith(`pack ${name} --pack-destination `), r.packs[0]).toBe(true);
}

/** stdout as ONE document: nothing before it, nothing after it but the line end. */
function oneDocument(stdout: string): Record<string, any> {
  expect(stdout.startsWith('{'), stdout.slice(0, 200)).toBe(true);
  expect(stdout.endsWith('}\n'), stdout.slice(-200)).toBe(true);
  return JSON.parse(stdout);
}

/** The members of the skill document of the revoked name. */
function expectRevokedDocument(doc: Record<string, any>): void {
  expect(doc.skillId).toBe(REVOKED_NAME);
  expect(doc.risk).toBe('critical');
  expect(doc.revocation.revoked).toBe(true);
  // The document is the skill result, not the one of a name npm does not have.
  expect('found' in doc).toBe(false);
  expect(doc.coverage).toBeUndefined();
}

describe('check --json on a critical result of the lookup: exit code 1', { timeout: 60_000 }, () => {
  it('RED-ON-BASE: check @malicious/bad-skill --offline --json writes the critical document and exits 1', () => {
    const r = run(['check', REVOKED_NAME, '--offline', '--json']);

    expectStandInServed(r, REVOKED_NAME);
    expectRevokedDocument(oneDocument(r.stdout));
    expect(r.status).toBe(1);
  });

  it('RED-ON-BASE: the same run with --ci writes the same document and exits 1', () => {
    const r = run(['check', REVOKED_NAME, '--offline', '--json', '--ci']);

    expectStandInServed(r, REVOKED_NAME);
    expectRevokedDocument(oneDocument(r.stdout));
    expect(r.status).toBe(1);
  });

  it('RED-ON-BASE: check skill:@malicious/bad-skill --offline --json writes the critical document and exits 1', () => {
    const r = run(['check', `skill:${REVOKED_NAME}`, '--offline', '--json'], deadRegistry);

    expectStandInServed(r, REVOKED_NAME);
    expectRevokedDocument(oneDocument(r.stdout));
    expect(r.status).toBe(1);
  });

  it('RED-ON-BASE: check mcp:@malicious/bad-skill --offline --json writes the critical document and exits 1', () => {
    const r = run(['check', `mcp:${REVOKED_NAME}`, '--offline', '--json'], deadRegistry);

    expectStandInServed(r, REVOKED_NAME);
    expectRevokedDocument(oneDocument(r.stdout));
    expect(r.status).toBe(1);
  });

  it('RED-ON-BASE: text and --json exit alike on the revoked name', () => {
    const text = run(['check', REVOKED_NAME, '--offline']);
    expectStandInServed(text, REVOKED_NAME);
    expect(text.stdout).toContain('CRITICAL RISK');

    const json = run(['check', REVOKED_NAME, '--offline', '--json']);
    expectStandInServed(json, REVOKED_NAME);
    expectRevokedDocument(oneDocument(json.stdout));

    expect(
      json.status,
      `check exits ${text.status} without --json and ${json.status} with it. `
      + 'Adding an output flag changed the verdict a pipeline reads.',
    ).toBe(text.status);
  });

  it('PIN: check @malicious/bad-skill --offline --ci prints CRITICAL RISK and the revocation, exit 1', () => {
    const r = run(['check', REVOKED_NAME, '--offline', '--ci']);

    expectStandInServed(r, REVOKED_NAME);
    expect(r.status).toBe(1);
    expect(r.stdout).toContain('CRITICAL RISK');
    expect(r.stdout.match(RISK_BAND)).toEqual(['CRITICAL RISK']);
    expect(r.stdout).toContain(`Revoked: ${REVOKED_REASON}`);
    expect(r.stdout).toContain(`Revocation:\n└─ [!!] Revoked: ${REVOKED_REASON}\n`);
    expect(r.stdout).toContain('Publisher: @malicious\n├─ [-] Not verified\n└─ (DNS verification skipped - offline mode)\n');
  });
});

/**
 * The order in the source, for the risk levels a run cannot drive to this
 * route: the step that sets the exit code stands between the lookup and the
 * `--json` document, and none stands below the document, where a `return` of
 * the `--json` branch would pass it by. The same invariant
 * __tests__/cli/json-exit-code-parity.test.ts holds for the five scan routes.
 */
describe('check settles the exit code of the lookup before it writes the document', () => {
  const LOOKUP = 'const checkPromise = checkSkill(';
  const RENDER = 'writeJsonStdout(result);';
  const ROUTE_END = '} catch (error) {';
  const SETTLES = ['finishWithFindings(', 'settleCheckVerdict('];

  const src = readFileSync(CLI_SRC, 'utf8');
  const from = src.indexOf(LOOKUP);
  const render = from < 0 ? -1 : src.indexOf(RENDER, from);
  const end = render < 0 ? -1 : src.indexOf(ROUTE_END, render);

  it('PIN: the lookup, its --json document and the end of the route are found in src/cli.ts', () => {
    // Non-vacuity: a rename would otherwise make the cell below pass over nothing.
    expect(from, `lookup marker not found: ${LOOKUP}`).toBeGreaterThanOrEqual(0);
    expect(src.indexOf(LOOKUP, from + 1), `the lookup marker is found twice: ${LOOKUP}`).toBe(-1);
    expect(render, `document marker not found after the lookup: ${RENDER}`).toBeGreaterThan(from);
    expect(end, `end of the route not found after the document: ${ROUTE_END}`).toBeGreaterThan(render);
  });

  it('RED-ON-BASE: the exit step stands between the lookup and the --json document, and none below it', () => {
    expect(from).toBeGreaterThanOrEqual(0);
    expect(render).toBeGreaterThan(from);
    expect(end).toBeGreaterThan(render);

    const above = src.slice(from, render);
    const below = src.slice(render, end);
    const settlesIn = (text: string): string[] => SETTLES.filter((call) => text.includes(call));

    expect(
      settlesIn(above).length,
      'the lookup writes its --json document before it settles the exit code: '
      + 'a return inside the --json branch skips the exit step',
    ).toBeGreaterThan(0);
    expect(
      settlesIn(below),
      'an exit step stands below the --json document, where only the text channel reaches it',
    ).toEqual([]);
  });
});

describe('check --json: the exit codes that stay', { timeout: 60_000 }, () => {
  it('PIN: a clean folder with --json says risk low and exits 0', () => {
    const r = run(['check', cleanTarget, '--no-registry', '--offline', '--json']);

    // A local folder is read where it is: nothing is downloaded.
    expect(r.packs).toEqual([]);
    const doc = oneDocument(r.stdout);
    expect(doc.risk).toBe('low');
    expect(r.status).toBe(0);
  });

  it('PIN: a scoped name npm does not have, --json: found false, target-not-found, no risk, exit 2', () => {
    const r = run(['check', SCOPED_MISS, '--offline', '--json']);

    expectStandInServed(r, SCOPED_MISS);
    const doc = oneDocument(r.stdout);
    expect(doc.found).toBe(false);
    expect(doc.coverage.reason).toBe('target-not-found');
    expect('risk' in doc).toBe(false);
    expect(r.status).toBe(2);
  });

  it('PIN: a bare name npm does not have, --json: found false, exit 2', () => {
    const r = run(['check', BARE_MISS, '--offline', '--json']);

    expectStandInServed(r, BARE_MISS);
    const doc = oneDocument(r.stdout);
    expect(doc.found).toBe(false);
    expect(r.status).toBe(2);
  });

  it('PIN: check --json with no target is a usage error: exit 64 and empty stdout, as check alone', () => {
    const json = run(['check', '--offline', '--json']);
    expect(json.packs).toEqual([]);
    expect(json.stdout).toBe('');
    expect(json.stderr).toMatch(/missing required argument/);
    expect(json.status).toBe(64);

    const text = run(['check', '--offline']);
    expect(text.stdout).toBe('');
    expect(text.status).toBe(64);
  });

  it('PIN: check on a name that is no identifier exits 1 with --json, as without it', () => {
    const json = run(['check', NOT_AN_IDENTIFIER, '--offline', '--json']);
    expect(json.packs).toEqual([]);
    expect(json.stdout).toBe('');
    expect(json.stderr).toContain('Error: Invalid skill identifier: unrecognized format.');
    expect(json.status).toBe(1);

    const text = run(['check', NOT_AN_IDENTIFIER, '--offline']);
    expect(text.stderr).toContain('Error: Invalid skill identifier: unrecognized format.');
    expect(text.status).toBe(1);
  });
});
