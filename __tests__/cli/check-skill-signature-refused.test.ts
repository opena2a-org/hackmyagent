/**
 * `hackmyagent check @publisher/skill` and the signature of the skill.
 *
 * The name takes one of two routes.
 *
 * 1. npm has it: the package is downloaded and scanned, and SKILL-001 runs
 *    the one signature verifier on each skill file. A signature block that is
 *    there and does not verify is a high finding, so the run ends with 1. An
 *    intact block under a key the person running the scan trusts passes. A
 *    skill with no block, and an intact block under a key that is not trusted,
 *    are medium; the second names the setting that holds the trusted keys.
 *
 * 2. npm does not have it: the publisher's DNS record and the built-in
 *    blocklist are read, and nothing of the skill is fetched. The output says
 *    in one line that no signature was checked, `--json` carries the same as
 *    the `signature` field, and the exit codes are the ones the route had.
 *
 * Hermetic: `npm` is a stand-in on PATH that hands back a tarball built here,
 * or answers that the name is not in the registry. The CLI runs with
 * `--offline`, a HOME and a user store made for the run, no proxy variables,
 * and __tests__/helpers/loopback-only.cjs preloaded. The trusted keys are set
 * for each run through `OPENA2A_TRUSTED_SIGNERS`, never taken from the
 * environment of the test process.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as zlib from 'node:zlib';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tarBytes } from '../helpers/archive-fixtures';
import { tempDir } from '../helpers/temp-dir';
import { signcryptSigned, testSigner } from '../helpers/signcrypt-signed';
import { checkSkill, SIGNATURE_NOT_CHECKED, signatureNotCheckedLine } from '../../src/checker/check-skill';
import { TRUSTED_SIGNERS_ENV, verifySigncryptSignature } from '../../src/plugins/signcrypt-block';

beforeAll(assertDistFresh);

const LOOPBACK_ONLY = path.join(__dirname, '..', 'helpers', 'loopback-only.cjs');
const NAME = '@publisher/skill';

// `npm pack <name> --pack-destination <dir>`: with a tarball to hand back it
// writes it there and prints its file name, as npm does; without one it
// answers as npm does for a name it does not have.
const NPM_STAND_IN = `#!/bin/sh
printf '%s\\n' "$*" >> "$HMA_TEST_NPM_CALLS"
[ "$1" = "pack" ] || exit 0
if [ -n "$HMA_TEST_TARBALL" ]; then
  cp "$HMA_TEST_TARBALL" "$4/publisher-skill-1.0.0.tgz" && echo publisher-skill-1.0.0.tgz
  exit
fi
cat >&2 <<EOF
npm error code E404
npm error 404 Not Found - GET https://registry.npmjs.org/$2 - Not found
npm error 404
npm error 404  '$2@*' is not in this registry.
EOF
exit 1
`;

const BODY = '---\nname: demo\ndescription: demo skill\n---\n# Demo\n\nSummarize a file.\n';
const SIGNER = testSigner();
const OTHER_KEY = testSigner('check-skill-a-key-nobody-trusts');
const INTACT = signcryptSigned(BODY, SIGNER);
/** A block that is there, over content whose hash is not the one it pins. */
const FAILS = INTACT.replace('Summarize a file.', 'Summarize two files.');
const INTACT_OTHER_KEY = signcryptSigned(BODY, OTHER_KEY);

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
}

/**
 * `check <target>` with the stand-in npm. `skill` is the SKILL.md of the
 * package npm hands back; without it npm does not have the name. `trusted` is
 * the whole of `OPENA2A_TRUSTED_SIGNERS` for the run.
 */
function check(options: { target?: string; skill?: string; at?: string[]; trusted?: string[]; flags?: string[] }): Run {
  const target = options.target ?? NAME;
  const dir = tempDir('hma-check-skill-signature-');
  const bin = path.join(dir, 'bin');
  const home = path.join(dir, 'home');
  const opena2aHome = path.join(dir, 'opena2a');
  for (const d of [bin, home, opena2aHome]) fs.mkdirSync(d);
  fs.writeFileSync(path.join(bin, 'npm'), NPM_STAND_IN, { mode: 0o755 });
  const calls = path.join(dir, 'npm-calls.log');
  fs.writeFileSync(calls, '');

  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const name of [
    'ANTHROPIC_API_KEY', TRUSTED_SIGNERS_ENV, 'HMA_TEST_TARBALL',
    'HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'all_proxy', 'NODE_USE_ENV_PROXY',
  ]) {
    delete env[name];
  }
  if (options.skill !== undefined) {
    const tarball = path.join(dir, 'fixture.tgz');
    const manifest = { name: NAME, version: '1.0.0', description: 'demo skill' };
    fs.writeFileSync(tarball, zlib.gzipSync(tarBytes([
      { name: 'package/package.json', kind: 'file', data: Buffer.from(JSON.stringify(manifest)) },
      ...(options.at ?? ['SKILL.md']).map((file) => (
        { name: `package/${file}`, kind: 'file' as const, data: Buffer.from(options.skill!) }
      )),
    ])));
    env.HMA_TEST_TARBALL = tarball;
  }
  if (options.trusted?.length) env[TRUSTED_SIGNERS_ENV] = options.trusted.join(',');

  const r = spawnSync(process.execPath, [CLI, 'check', target, '--offline', '--ci', ...(options.flags ?? [])], {
    encoding: 'utf8',
    timeout: 120_000,
    maxBuffer: 64 * 1024 * 1024,
    env: {
      ...env,
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      HOME: home,
      OPENA2A_HOME: opena2aHome,
      PATH: `${bin}${path.delimiter}${process.env.PATH ?? ''}`,
      NODE_OPTIONS: [env.NODE_OPTIONS, `--require "${LOOPBACK_ONLY}"`].filter(Boolean).join(' '),
      HMA_TEST_NPM_CALLS: calls,
    },
  });
  // The stand-in, not the real npm, answered the download.
  expect(fs.readFileSync(calls, 'utf8'), r.stderr).toContain(`pack ${target}`);
  return { status: r.status, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

type Finding = { checkId: string; passed: boolean; severity: string; message: string; file?: string };

/** The SKILL-001 finding of a `--json` run on the package route. */
function skill001(run: Run): Finding {
  const doc = JSON.parse(run.stdout);
  expect(doc.type, run.stderr).toBe('npm-package');
  expect(doc.coverage.measured).toBe(true);
  const found = (doc.findings as Finding[]).filter((f) => f.checkId === 'SKILL-001');
  expect(found.map((f) => f.file), 'one SKILL-001 finding, on the skill file').toEqual(['SKILL.md']);
  return found[0];
}

describe('check @publisher/skill, a package npm has: the signature of its skill file', { timeout: 600_000 }, () => {
  it('a block that is there and does not verify is refused: high, exit 1', () => {
    expect(verifySigncryptSignature(FAILS, [SIGNER.publicKey])).toEqual({ signed: false, reason: 'hash-mismatch' });

    // With the signer trusted and with no trusted key: the block fails either way.
    for (const trusted of [[SIGNER.publicKey], []]) {
      const run = check({ skill: FAILS, trusted, flags: ['--json'] });
      const finding = skill001(run);
      expect(finding.passed).toBe(false);
      expect(finding.severity).toBe('high');
      expect(finding.message).toBe('Skill is unsigned - the file changed after it was signed');
      expect(run.status).toBe(1);
    }
  });

  it('and the text report ends with 1 as well, naming the finding as high', () => {
    const run = check({ skill: FAILS, trusted: [SIGNER.publicKey], flags: ['--verbose'] });
    expect(run.status, run.stderr).toBe(1);
    expect(run.stdout).toContain('1 high-severity issue found');
    expect(run.stdout).toMatch(/HIGH {2}Unsigned Skill\n\s+│ SKILL\.md\n\s+│ This skill carries a signature block that does not verify/);
    expect(run.stdout).toContain('Check: SKILL-001');
    expect(run.stdout).not.toMatch(/signature verified/i);
  });

  it('in any folder of the package: high for each skill file, exit 1', () => {
    const at = [
      'skills/demo/SKILL.md',
      'docs/SKILL.md',
      'examples/demo/SKILL.md',
      'test/SKILL.md',
      'scripts/SKILL.md',
      'tools/demo.skill.md',
      '.claude/skills/demo/SKILL.md',
    ];
    const run = check({ skill: FAILS, at, trusted: [SIGNER.publicKey], flags: ['--json'] });
    const doc = JSON.parse(run.stdout);
    expect(doc.type, run.stderr).toBe('npm-package');
    const found = (doc.findings as Finding[]).filter((f) => f.checkId === 'SKILL-001');
    expect(found.map((f) => f.file).sort()).toEqual([...at].sort());
    for (const finding of found) {
      expect(finding.passed, finding.file).toBe(false);
      expect(finding.severity, finding.file).toBe('high');
    }
    expect(run.status).toBe(1);
  });

  it('the same file with an intact block under a trusted key passes SKILL-001', () => {
    expect(verifySigncryptSignature(INTACT, [SIGNER.publicKey]).signed).toBe(true);

    const run = check({ skill: INTACT, trusted: [SIGNER.publicKey], flags: ['--json'] });
    const doc = JSON.parse(run.stdout);
    expect(doc.type, run.stderr).toBe('npm-package');
    expect(doc.coverage.measured).toBe(true);
    const failed = (doc.findings as Finding[]).filter((f) => f.checkId === 'SKILL-001' && !f.passed);
    expect(failed).toEqual([]);
    expect(run.status).toBe(0);
  });

  it('no block: medium, as before', () => {
    const run = check({ skill: BODY, trusted: [SIGNER.publicKey], flags: ['--json'] });
    const finding = skill001(run);
    expect(finding.passed).toBe(false);
    expect(finding.severity).toBe('medium');
    expect(finding.message).toBe('Skill is unsigned - cannot verify authenticity or integrity');
    expect(run.status).toBe(0);
  });

  it('an intact block under a key that is not trusted: medium, and the setting is named', () => {
    expect(verifySigncryptSignature(INTACT_OTHER_KEY, [SIGNER.publicKey])).toEqual({ signed: false, reason: 'untrusted-signer' });

    const run = check({ skill: INTACT_OTHER_KEY, trusted: [SIGNER.publicKey], flags: ['--json'] });
    const finding = skill001(run);
    expect(finding.passed).toBe(false);
    expect(finding.severity).toBe('medium');
    expect(finding.message).toContain('OPENA2A_TRUSTED_SIGNERS');
    expect(run.status).toBe(0);
  });

  it('a signer key the package names itself is not trusted: with no trusted key set, the intact block is medium', () => {
    const run = check({ skill: INTACT, trusted: [], flags: ['--json'] });
    const finding = skill001(run);
    expect(finding.passed).toBe(false);
    expect(finding.severity).toBe('medium');
    expect(finding.message).toContain('OPENA2A_TRUSTED_SIGNERS');
  });
});

describe('check @publisher/skill, a name npm does not have: no signature was checked', { timeout: 120_000 }, () => {
  const LINE = 'Signature: not checked. Nothing of the skill was fetched, so there was no signature to verify.';
  const FIELD = {
    checked: false,
    reason: 'nothing-fetched',
    detail: 'Nothing of the skill was fetched, so there was no signature to verify.',
  };

  it('the line and the field say the same thing', () => {
    expect(signatureNotCheckedLine()).toBe(LINE);
    expect(SIGNATURE_NOT_CHECKED).toEqual(FIELD);
  });

  it('checkSkill carries the field, whatever the publisher record says', async () => {
    for (const mockVerified of [true, false]) {
      const result = await checkSkill(NAME, { mockVerified });
      expect(result.publisher.verified).toBe(mockVerified);
      expect(result.signature).toEqual(FIELD);
    }
  });

  it('text: the line is printed once, the exit code is 2 as before', () => {
    const run = check({});
    expect(run.status, run.stderr).toBe(2);
    expect(run.stdout).toContain('Publisher: @publisher\n');
    expect(run.stdout.split('\n').filter((l) => l === LINE)).toEqual([LINE]);
    expect(`${run.stdout}${run.stderr}`).not.toMatch(/signature verified|verified signature|\[\+\] signature/i);
  });

  it('--json: the field is there, the exit code is 2 as before', () => {
    const run = check({ flags: ['--json'] });
    expect(run.status, run.stderr).toBe(2);
    const doc = JSON.parse(run.stdout);
    expect(doc.found).toBe(false);
    expect(doc.coverage.measured).toBe(false);
    expect(doc.publisher.name).toBe('publisher');
    expect(doc.signature).toEqual(FIELD);
  });

  it('a name on the blocklist: the line and the field, CRITICAL and exit 1 as before', () => {
    const text = check({ target: '@malicious/bad-skill' });
    expect(text.status, text.stderr).toBe(1);
    expect(text.stdout).toContain('CRITICAL RISK');
    expect(text.stdout.split('\n').filter((l) => l === LINE)).toEqual([LINE]);

    const json = check({ target: '@malicious/bad-skill', flags: ['--json'] });
    expect(json.status, json.stderr).toBe(1);
    const doc = JSON.parse(json.stdout);
    expect(doc.risk).toBe('critical');
    expect(doc.signature).toEqual(FIELD);
  });
});
