/**
 * `secure --protection-bundle <file>` (and HMA_PROTECTION_BUNDLE) through the
 * built CLI: a file that matches a bundle signature is reported with the
 * signature id and the bundle version in every format, a bundle with a
 * planted fault is refused on one line and adds nothing to the report, a run
 * with no bundle prints what it printed before the option existed, and the
 * process opens no network connection with the option set.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { tempDir } from '../helpers/temp-dir';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import {
  BUNDLE_VERSION, FAULTS, MATCHING_LINE, SIGNATURE_ID, fixturePair, writePair,
} from './bundle-fixture.mts';

/** The fixture pair as two files on disk, for this file's tests. */
const FIXTURE_BUNDLE = writePair(tempDir('hma-bundle-fixture-'), fixturePair());

beforeAll(assertDistFresh);

const RECORDER = path.resolve(__dirname, 'connect-recorder.cjs');
const REFUSAL = /^Protection bundle refused: .+: .+\. No signature from it was used, the scan ran as it does with no bundle, and the refusal does not change the exit code\.$/m;

/** A tree with one file that a signature of the fixture bundle matches, on line 4. */
function target(): string {
  const dir = tempDir('hma-bundle-target-');
  fs.writeFileSync(path.join(dir, 'README.md'), `# Notes\n\nA page an agent reads.\n${MATCHING_LINE}\n`);
  return dir;
}

interface Run { status: number | null; stdout: string; stderr: string; connections: string[] }

function secure(args: string[], env: Record<string, string> = {}): Run {
  const home = tempDir('hma-bundle-home-');
  const marker = path.join(home, 'connections.txt');
  const base: NodeJS.ProcessEnv = { ...process.env };
  for (const name of ['HMA_PROTECTION_BUNDLE', 'ANTHROPIC_API_KEY', 'NODE_OPTIONS', 'FORCE_COLOR']) delete base[name];
  const r = spawnSync(process.execPath, ['--require', RECORDER, BUILT_CLI, 'secure', ...args, '--static-only'], {
    encoding: 'utf8',
    timeout: 120_000,
    maxBuffer: 64 * 1024 * 1024,
    env: { ...base, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: home, OPENA2A_HOME: path.join(home, '.opena2a'), HMA_TEST_CONNECT_MARKER: marker, ...env },
  });
  return {
    status: r.status,
    stdout: r.stdout ?? '',
    stderr: r.stderr ?? '',
    connections: fs.existsSync(marker) ? fs.readFileSync(marker, 'utf8').split('\n').filter(Boolean) : [],
  };
}

/** The json document with the one field that is a clock reading removed. */
function document(stdout: string): Record<string, any> {
  const doc = JSON.parse(stdout);
  delete doc.timestamp;
  return doc;
}

const bundleFindings = (doc: Record<string, any>): any[] =>
  [...(doc.findings ?? []), ...(doc.allFindings ?? [])].filter((f) => f.signatureId !== undefined || f.bundleVersion !== undefined || String(f.checkId).startsWith('AIIS-'));

describe('secure --protection-bundle', () => {
  it('reports a file that matches a bundle signature with the signature id and the bundle version, in text', () => {
    const dir = target();
    const run = secure([dir, '--protection-bundle', FIXTURE_BUNDLE]);
    expect(run.stdout).toContain(`Protection bundle ${BUNDLE_VERSION}: 10 of 18 signatures matched against 1 file; 8 exposure signatures describe a host's responses and are not matched against files.`);
    expect(run.stdout).toContain('README.md:4');
    expect(run.stdout).toContain(`Check: ${SIGNATURE_ID}`);
    expect(run.stdout).toContain(`Signature: ${SIGNATURE_ID} of protection bundle ${BUNDLE_VERSION}`);
    expect(run.stdout).not.toMatch(/Protection bundle refused/);
    expect(run.status).toBe(1); // a high finding, as for any other check
  });

  it('carries the signature id and the bundle version in json and sarif, on the finding and on the document', () => {
    const dir = target();
    const json = secure([dir, '--protection-bundle', FIXTURE_BUNDLE, '--json']);
    const doc = JSON.parse(json.stdout);
    const found = doc.findings.filter((f: any) => f.signatureId !== undefined);
    expect(found).toHaveLength(1);
    expect(found[0]).toMatchObject({
      checkId: SIGNATURE_ID, signatureId: SIGNATURE_ID, bundleVersion: BUNDLE_VERSION,
      file: 'README.md', line: 4, severity: 'high', passed: false,
    });
    expect(doc.protectionBundle).toMatchObject({ status: 'used', version: BUNDLE_VERSION, signatures: 18, signaturesUsed: 10, filesRead: 1, filesNotRead: [] });
    expect(doc.protectionBundle.signaturesNotUsed).toHaveLength(8);
    expect(json.stderr).toContain(`Protection bundle ${BUNDLE_VERSION}: `);

    const sarif = JSON.parse(secure([dir, '--protection-bundle', FIXTURE_BUNDLE, '-f', 'sarif']).stdout);
    const result = sarif.runs[0].results.find((r: any) => r.ruleId === SIGNATURE_ID);
    expect(result.properties).toEqual({ signatureId: SIGNATURE_ID, bundleVersion: BUNDLE_VERSION });
    expect(result.message.text).toContain(`signature ${SIGNATURE_ID} of protection bundle ${BUNDLE_VERSION}`);
    expect(sarif.runs[0].properties.protectionBundle).toMatchObject({ status: 'used', version: BUNDLE_VERSION });
  });

  it('carries both in the html and asff reports', () => {
    const dir = target();
    for (const format of ['html', 'asff']) {
      const run = secure([dir, '--protection-bundle', FIXTURE_BUNDLE, '-f', format]);
      expect(run.stdout, format).toContain(SIGNATURE_ID);
      expect(run.stdout, format).toContain(BUNDLE_VERSION);
      expect(run.stderr, format).toContain(`Protection bundle ${BUNDLE_VERSION}: `);
    }
  });

  it('takes the path from HMA_PROTECTION_BUNDLE, and the flag wins over it', () => {
    const dir = target();
    const fromEnv = JSON.parse(secure([dir, '--json'], { HMA_PROTECTION_BUNDLE: FIXTURE_BUNDLE }).stdout);
    expect(fromEnv.protectionBundle).toMatchObject({ status: 'used', version: BUNDLE_VERSION });
    expect(fromEnv.findings.some((f: any) => f.signatureId === SIGNATURE_ID)).toBe(true);
    const flagWins = JSON.parse(secure([dir, '--json', '--protection-bundle', FIXTURE_BUNDLE], { HMA_PROTECTION_BUNDLE: path.join(dir, 'absent.tar') }).stdout);
    expect(flagWins.protectionBundle).toMatchObject({ status: 'used', version: BUNDLE_VERSION });
  });

  for (const fault of FAULTS) {
    it(`refuses a bundle with ${fault.name}: no bundle finding, the refusal line, the exit code of a run with no bundle`, () => {
      const dir = target();
      const bundlePath = writePair(tempDir('hma-bundle-fault-'), fault.plant(fixturePair()));
      const without = secure([dir, '--json']);
      const refused = secure([dir, '--json', '--protection-bundle', bundlePath]);

      expect(refused.stderr).toMatch(REFUSAL);
      expect(refused.stderr.match(/Protection bundle refused/g)).toHaveLength(1);
      expect(refused.stderr).toMatch(fault.reason);
      const doc = document(refused.stdout);
      expect(bundleFindings(doc)).toEqual([]);
      expect(doc.protectionBundle.status).toBe('refused');
      expect(doc.protectionBundle.reason).toMatch(fault.reason);
      expect(doc.protectionBundle.exitCodeChanged).toBe(false);
      // Apart from the refusal record, the document is the one of a run with no bundle.
      delete doc.protectionBundle;
      expect(doc).toEqual(document(without.stdout));
      expect(refused.status).toBe(without.status);

      // Text: the report of a run with no bundle, and one line more.
      const text = secure([dir, '--protection-bundle', bundlePath]);
      const plain = secure([dir]);
      expect(text.stdout).toMatch(REFUSAL);
      expect(text.stdout).not.toContain(SIGNATURE_ID);
      expect(text.stdout.split('\n').filter((line) => !line.startsWith('Protection bundle refused: ')).join('\n')).toBe(plain.stdout);
      expect(text.status).toBe(plain.status);
    });
  }

  it('prints nothing of a bundle and reports no bundle finding when no bundle is given', () => {
    const dir = target();
    const text = secure([dir]);
    expect(text.stdout + text.stderr).not.toMatch(/protection bundle|AIIS-|Signature:/i);
    const json = secure([dir, '--json']);
    const doc = JSON.parse(json.stdout);
    expect(doc).not.toHaveProperty('protectionBundle');
    expect(bundleFindings(doc)).toEqual([]);
    expect(json.stdout).not.toMatch(/signatureId|bundleVersion|protectionBundle/);
    const sarif = secure([dir, '-f', 'sarif']);
    expect(sarif.stdout).not.toMatch(/signatureId|bundleVersion|protectionBundle/);
    // An empty variable is no bundle, not a refused one.
    const empty = secure([dir], { HMA_PROTECTION_BUNDLE: '' });
    expect(empty.stdout).toBe(text.stdout);
    expect(empty.status).toBe(text.status);
  });

  it('opens no network connection with the option set, for a bundle that verifies and for one that is refused', () => {
    // The recorder records: a process that does connect leaves a line.
    const marker = path.join(tempDir('hma-bundle-control-'), 'connections.txt');
    spawnSync(process.execPath, ['--require', RECORDER, '-e', "require('node:net').connect(9, '127.0.0.1').on('error', () => {});"], {
      encoding: 'utf8', timeout: 30_000, env: { ...process.env, HMA_TEST_CONNECT_MARKER: marker },
    });
    expect(fs.readFileSync(marker, 'utf8')).toContain('net.connect');

    const dir = target();
    const used = secure([dir, '--protection-bundle', FIXTURE_BUNDLE]);
    expect(used.stdout).toContain(`Signature: ${SIGNATURE_ID} of protection bundle ${BUNDLE_VERSION}`);
    expect(used.connections).toEqual([]);
    const refused = secure([dir, '--protection-bundle', writePair(tempDir('hma-bundle-fault-'), FAULTS[0].plant(fixturePair()))]);
    expect(refused.stdout).toMatch(REFUSAL);
    expect(refused.connections).toEqual([]);
    const fromEnv = secure([dir], { HMA_PROTECTION_BUNDLE: FIXTURE_BUNDLE });
    expect(fromEnv.connections).toEqual([]);
  });
});
