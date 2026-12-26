// #1068 — what `check <skill identifier>` reports today on the two routes a
// change to the revocation lookup has to leave as they are. These tests hold
// that output; a change to the lookup leaves this file unchanged.
//
// 1. The revoked route. `checkSkill` with `mockRevoked` is the one seam that
//    marks a skill revoked whatever its name: `revoked: true`, the reason
//    "Skill has been revoked for security reasons", a revocation time and a
//    check time taken during the call, and the risk CRITICAL — above a
//    verified publisher and above elevated permissions.
//
// 2. A scoped name npm does not have. The CLI prints the npm not-found block
//    with its verify URL, then the publisher record, and exits 2, in text and
//    in `--json`. The names here include ones that share the scope, the skill
//    name, or the spelling in another case with `@malicious/bad-skill`, the
//    one name the lookup's built-in list holds, and names drawn anew on each
//    run.
//
// The CLI cells spawn the built CLI with `--offline`, which skips the Registry
// and the DNS lookup, and a PATH-injected `npm` shim that emits npm's real
// E404 for `pack` (the shim of check-scoped-npm-miss.test.ts), so no run
// touches the network. The generated names come from the run's seed
// (__tests__/helpers/run-seed.ts): `HMA_TEST_SEED=0x… npx vitest run <this
// file>` repeats a run exactly.

import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { delimiter, join } from 'node:path';
import { checkSkill } from '../../src/checker/check-skill';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { runSeed, seedLine } from '../helpers/run-seed';
import { tempDir } from '../helpers/temp-dir';

const SEED = runSeed();

const REVOKED_REASON = 'Skill has been revoked for security reasons';
const OFFLINE_REASON = 'DNS verification skipped (offline mode)';
const RISK_BAND = /\b(LOW|MEDIUM|HIGH|CRITICAL) RISK\b/;

/** mulberry32 from `seed`. */
function rng(seed: number): () => number {
  let state = seed;
  return () => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return (t ^ (t >>> 14)) >>> 0;
  };
}

interface ScopedName {
  /** The identifier given to `check`. */
  name: string;
  /** Its scope without the `@`: the publisher the record names. */
  scope: string;
  /** What a failing expectation says first. */
  what: string;
}

const LETTERS = 'abcdefghijklmnopqrstuvwxyz';
const NAME_CHARS = `${LETTERS}0123456789-`;

/** `count` scoped names under a scope that starts `hma-fixture-unpublished-`, drawn from the run's seed. */
function generatedNames(count: number): ScopedName[] {
  const next = rng(SEED);
  const run = (length: number): string => {
    let s = LETTERS[next() % LETTERS.length];
    for (let i = 1; i < length - 1; i++) s += NAME_CHARS[next() % NAME_CHARS.length];
    return s + LETTERS[next() % LETTERS.length];
  };
  const names: ScopedName[] = [];
  for (let index = 0; index < count; index++) {
    const scope = `hma-fixture-unpublished-${run(6)}`;
    names.push({ name: `@${scope}/${run(4 + (next() % 9))}`, scope, what: `${seedLine(SEED)}, case ${index}` });
  }
  return names;
}

const fixed = (name: string, what: string): ScopedName => ({ name, scope: name.slice(1, name.indexOf('/')), what });

const GENERATED = generatedNames(3);

/** Scoped names npm does not have. The shim answers E404 for each, so none is looked up. */
const UNPUBLISHED: ScopedName[] = [
  fixed('@opena2a-fixture-nonexistent-761/skill-do-not-publish', 'the fixture name of #761'),
  fixed('@malicious/good-skill', 'the scope of the listed name, another skill'),
  fixed('@hma-fixture-unpublished/bad-skill', 'the skill of the listed name, another scope'),
  fixed('@malicious/bad-skill-2', 'the listed name with a suffix'),
  fixed('@MALICIOUS/BAD-SKILL', 'the listed name in upper case'),
  ...GENERATED,
];

describe('checkSkill marks a skill revoked on the mockRevoked route (#1068)', () => {
  const SKILLS = [
    '@any/revoked-skill',
    '@opena2a/security',
    '@malicious/bad-skill',
    ...GENERATED.map((g) => g.name),
  ];

  it.each(SKILLS)('%s: revoked, with the reason, both times and CRITICAL', async (skillId) => {
    const what = `${skillId} (${seedLine(SEED)})`;
    const before = Date.now();
    const result = await checkSkill(skillId, { mockRevoked: true, skipDnsVerification: true });
    const after = Date.now();

    expect(result.skillId, what).toBe(skillId);
    expect(result.revocation.revoked, what).toBe(true);
    expect(result.revocation.reason, what).toBe(REVOKED_REASON);
    for (const at of [result.revocation.revokedAt, result.revocation.checkedAt]) {
      expect(at, what).toBeInstanceOf(Date);
      expect((at as Date).getTime(), what).toBeGreaterThanOrEqual(before);
      expect((at as Date).getTime(), what).toBeLessThanOrEqual(after);
    }
    expect(result.risk, what).toBe('critical');
  });

  it('is CRITICAL for a verified publisher with one safe permission, which is LOW without it', async () => {
    const options = { mockVerified: true, manifest: { permissions: ['messages:read'] } };

    const control = await checkSkill('@verified/safe-skill', options);
    expect(control.risk).toBe('low');

    const result = await checkSkill('@verified/safe-skill', { ...options, mockRevoked: true });
    expect(result.publisher.verified).toBe(true);
    expect(result.revocation.revoked).toBe(true);
    expect(result.revocation.reason).toBe(REVOKED_REASON);
    expect(result.risk).toBe('critical');
  });

  it('is CRITICAL with elevated permissions, which are HIGH without it, and still lists them', async () => {
    const options = { mockVerified: true, manifest: { permissions: ['shell:execute', 'filesystem:*'] } };

    const control = await checkSkill('@verified/risky-skill', options);
    expect(control.risk).toBe('high');

    const result = await checkSkill('@verified/risky-skill', { ...options, mockRevoked: true });
    expect(result.permissions.dangerous).toEqual(['shell:execute', 'filesystem:*']);
    expect(result.revocation.revoked).toBe(true);
    expect(result.risk).toBe('critical');
  });

  it('keeps the revocation in the JSON form of the result', async () => {
    const result = await checkSkill('@any/revoked-skill', { mockRevoked: true, skipDnsVerification: true });
    const document = JSON.parse(JSON.stringify(result));

    expect(document.skillId).toBe('@any/revoked-skill');
    expect(document.risk).toBe('critical');
    expect(document.revocation.revoked).toBe(true);
    expect(document.revocation.reason).toBe(REVOKED_REASON);
    expect(document.revocation.revokedAt).toBe((result.revocation.revokedAt as Date).toISOString());
    expect(document.revocation.checkedAt).toBe(result.revocation.checkedAt.toISOString());
  });

  it.each(UNPUBLISHED)('control, $name without mockRevoked: MEDIUM for the unverified publisher', async ({ name, scope, what }) => {
    const result = await checkSkill(name, { skipDnsVerification: true });

    expect(result.publisher, what).toEqual({
      name: scope,
      verified: false,
      verificationMethod: 'none',
      failureReason: OFFLINE_REASON,
    });
    expect(result.revocation.revoked, what).not.toBe(true);
    expect(result.revocation.reason, what).not.toBe(REVOKED_REASON);
    expect(result.risk, what).toBe('medium');
  });
});

describe('check on a scoped name npm does not have: not found, exit 2 (#1068)', { timeout: 60_000 }, () => {
  let stubDir = '';
  let markerFile = '';
  let home = '';

  beforeAll(() => {
    // This suite spawns the built CLI: a missing or stale build fails it.
    assertDistFresh();
    const found = spawnSync('sh', ['-c', 'command -v npm'], { encoding: 'utf8' });
    const realNpm = (found.stdout || '').trim();
    if (realNpm.length === 0) throw new Error('npm is not on PATH: the shim hands every call but `pack` to it');

    home = tempDir('hma-home-1068-');
    stubDir = tempDir('hma-npm-shim-1068-');
    markerFile = join(stubDir, 'invocations.log');
    writeFileSync(
      join(stubDir, 'npm'),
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
  });

  function runCheck(target: string, extra: string[]) {
    writeFileSync(markerFile, '');
    const res = spawnSync('node', [BUILT_CLI, 'check', target, '--offline', '--ci', ...extra], {
      encoding: 'utf8',
      timeout: 30_000,
      env: {
        ...process.env,
        HOME: home,
        PATH: `${stubDir}${delimiter}${process.env.PATH ?? ''}`,
        HMA_TEST_NPM_SHIM_MARKER: markerFile,
      },
    });
    // Non-vacuity: the shim, not the real npm, answered the download.
    expect(readFileSync(markerFile, 'utf8')).toContain(`pack ${target}`);
    return res;
  }

  it.each(UNPUBLISHED)('$name --json: the not-found document with the publisher record, exit 2', ({ name, scope, what }) => {
    const res = runCheck(name, ['--json']);

    expect(res.status, what).toBe(2);
    const stdout = res.stdout || '';
    const parsed = JSON.parse(stdout.trim());
    expect(parsed.name, what).toBe(name);
    expect(parsed.found, what).toBe(false);
    expect(parsed.ecosystem, what).toBe('npm');
    expect(parsed.error, what).toBe(`Package "${name}" not found on npm.`);
    expect(parsed.errorHint, what).toBe(`Verify the URL: https://www.npmjs.com/package/${name}`);
    expect(parsed.coverage.measured, what).toBe(false);
    expect(parsed.coverage.examined, what).toBe(0);
    expect(parsed.coverage.reason, what).toBe('target-not-found');
    expect(parsed.coverage.detail, what).toBe(`${name} was not found on npm, so nothing was scanned.`);
    expect(parsed.publisher, what).toEqual({
      name: scope,
      verified: false,
      verificationMethod: 'none',
      failureReason: OFFLINE_REASON,
    });
    // The document is the not-found one: it has no risk band and no skill
    // result, and nothing in it marks the name revoked.
    expect(parsed.risk, what).toBeUndefined();
    expect(parsed.skillId, what).toBeUndefined();
    expect(parsed.permissions, what).toBeUndefined();
    expect(parsed.revocation?.revoked, what).not.toBe(true);
    expect(stdout, what).not.toContain(REVOKED_REASON);
  });

  it.each(UNPUBLISHED)('$name plain output: the not-found block and the publisher record, exit 2', ({ name, scope, what }) => {
    const res = runCheck(name, []);

    expect(res.status, what).toBe(2);
    const stderr = res.stderr || '';
    expect(stderr, what).toContain(`Package not found: ${name} (npm)`);
    expect(stderr, what).toContain(`Verify the URL: https://www.npmjs.com/package/${name}`);
    const stdout = res.stdout || '';
    expect(stdout, what).toContain(
      `Publisher: @${scope}\n├─ [-] Not verified\n└─ (DNS verification skipped - offline mode)\n`,
    );
    // No verdict is printed about a name that was not fetched.
    const all = `${stdout}${stderr}`;
    expect(all, what).not.toMatch(RISK_BAND);
    expect(all, what).not.toContain('[!!] Revoked');
    expect(all, what).not.toContain(REVOKED_REASON);
    expect(all, what).not.toContain('Permissions:');
  });

  it('--verbose prints the reason the publisher is not verified, exit 2', () => {
    const { name, scope } = UNPUBLISHED[0];
    const res = runCheck(name, ['--verbose']);

    expect(res.status).toBe(2);
    expect(res.stderr || '').toContain(`Verify the URL: https://www.npmjs.com/package/${name}`);
    expect(res.stdout || '').toContain(`Publisher: @${scope}\n├─ [-] Not verified\n└─ Reason: ${OFFLINE_REASON}\n`);
    expect(res.stdout || '').not.toMatch(RISK_BAND);
  });
});
