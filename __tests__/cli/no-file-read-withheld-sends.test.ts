/**
 * #1151 — what a run that reaches no verdict holds back, counted, at the built
 * command.
 *
 * A `secure` run whose checks read no file of the target exits 2 and sends
 * nothing. The line that says so names the withheld channels; it now also says
 * how many they are and how many findings were not sent, and `--json` carries
 * the same two numbers as `outboundWithheld`.
 *
 * One block per route, each with its control, so no cell can pass by never
 * sending:
 *   - the Registry publish (`--publish`): an empty directory sends nothing, a
 *     directory with one file the checks read does send;
 *   - the contribution (`--contribute`, and the stored setting): the same pair;
 *   - the version report (`--version-id`): the same pair;
 *   - the classification statistics of a run under the stored setting: a tree
 *     with an input the run could not read holds them back and names them
 *     last, the same tree with every file readable sends them;
 *   - `check --json` over a tree whose every file is unreadable: no verdict,
 *     exit 2, the unread inputs named and counted.
 * A run that sends nothing because it could not read an input prints the same
 * line, so it carries the same two numbers.
 *
 * Hermetic: the Registry is the capture server on localhost
 * (__tests__/helpers/outbound-capture.ts) and the command runs under the
 * loopback-only preload, so no connection leaves the host.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { outboundWithheld, outboundWithheldClause } from '../../src/hardening/settled-outcome';
import {
  bodies,
  contributedEvent,
  localPathsIn,
  queuedEvents,
  runCli,
  seedContributionQueue,
  startCaptureRegistry,
  type CaptureRegistry,
  type CliRun,
} from '../helpers/outbound-capture';

beforeAll(assertDistFresh);

describe('the record of what a run held back', () => {
  const counts = { critical: 1, high: 2, medium: 3, low: 4 };

  it('is absent when no channel was withheld', () => {
    expect(outboundWithheld({ counts }, [])).toBeUndefined();
  });

  it('counts the channels and every counted finding, and prints both', () => {
    const record = outboundWithheld({ counts }, ['--publish', 'contribution']);
    expect(record).toEqual({ channels: ['--publish', 'contribution'], channelCount: 2, findingsNotSent: 10 });
    expect(outboundWithheldClause(record!)).toBe('Withheld: --publish, contribution (2 channels). Findings not sent: 10.');
    expect(outboundWithheldClause(outboundWithheld({ counts: { critical: 0, high: 0, medium: 0, low: 0 } }, ['--ci-publish'])!))
      .toBe('Withheld: --ci-publish (1 channel). Findings not sent: 0.');
  });
});

const PUBLISH_ROUTE = 'POST /api/v1/trust/publish';
const CONTRIBUTE_ROUTE = 'POST /api/v1/contribute';
const VERSION_ROUTE = 'POST /internal/scan-result';
const STATS_ROUTE = 'POST /api/v1/nanomind/telemetry';
const NOTHING_SENT = 'Registry: nothing sent — no check read a file the target holds, so the run reaches no verdict.';

let scratch = '';
let registry: CaptureRegistry;
/** A directory that holds nothing. */
let empty = '';
/** A directory that holds one file, which the checks read. */
let oneFile = '';
let runs = 0;

const run = (args: string[], before?: (dirs: { home: string; opena2aHome: string }) => void): CliRun =>
  runCli(args, { runDir: path.join(scratch, `run-${++runs}`), registry, before });
const document = (r: CliRun): Record<string, any> => JSON.parse(r.stdout.slice(r.stdout.indexOf('{')));
const counted = (doc: Record<string, any>): number =>
  doc.counts.critical + doc.counts.high + doc.counts.medium + doc.counts.low;
const withheldLines = (r: CliRun): string[] => r.stderr.split('\n').filter((l) => l.startsWith('Registry: nothing sent'));

beforeAll(async () => {
  scratch = tempDir('hma-1151-sends-');
  registry = await startCaptureRegistry(scratch);
  empty = path.join(scratch, 'empty-target');
  fs.mkdirSync(empty);
  oneFile = path.join(scratch, 'one-file-target');
  fs.mkdirSync(oneFile);
  fs.writeFileSync(path.join(oneFile, 'package.json'), '{"name":"one-read-file","version":"1.0.0"}\n');
}, 60_000);

afterAll(() => registry?.stop());

describe('secure --publish over a directory its checks read no file in', { timeout: 600_000 }, () => {
  const SECURE = ['--no-machine-posture', '--static-only', '--publish'];

  it('sends nothing, says how many channels and findings it held back, and exits 2', () => {
    const json = run(['secure', empty, ...SECURE, '--json']);
    const text = run(['secure', empty, ...SECURE]);
    const doc = document(json);
    const findings = counted(doc);
    // The run lists a finding (the missing .gitignore), so the count is not
    // the count of an empty list.
    expect(findings).toBeGreaterThan(0);
    expect(doc.verdict).toBeNull();
    expect(doc.outboundWithheld).toEqual({ channels: ['--publish'], channelCount: 1, findingsNotSent: findings });
    expect(doc.publish).toEqual({ success: false, attempted: false, reason: 'unmeasured' });
    for (const r of [json, text]) {
      expect(r.requests).toEqual([]);
      expect(withheldLines(r)).toEqual([
        `${NOTHING_SENT} Withheld: --publish (1 channel). Findings not sent: ${findings}. Scan the directory that holds the project files to publish.`,
      ]);
      expect(r.status).toBe(2);
    }
  });

  it('control: the same run over a directory with one read file publishes, and carries no withheld record', () => {
    const json = run(['secure', oneFile, ...SECURE, '--json']);
    const text = run(['secure', oneFile, ...SECURE]);
    const doc = document(json);
    expect(doc.verdict).toBe('warn');
    expect(doc).not.toHaveProperty('outboundWithheld');
    expect(doc.publish.success).toBe(true);
    for (const r of [json, text]) {
      const published = bodies(r, PUBLISH_ROUTE);
      expect(published).toHaveLength(1);
      // The request names the package and holds no path of this run.
      expect(localPathsIn(published[0], [scratch, oneFile, r.cwd, r.home])).toEqual([]);
      expect(r.stderr).not.toContain('nothing sent');
      expect(r.status).toBe(0);
    }
  });
});

describe('the contribution of a secure run over a directory its checks read no file in', { timeout: 600_000 }, () => {
  const SECURE = ['--no-machine-posture', '--static-only'];

  it('sends nothing, queues nothing, says how many channels and findings it held back, and exits 2', () => {
    // The opt-in both ways: the flag for one run, and the stored setting.
    const flag = run(['secure', empty, ...SECURE, '--contribute']);
    const stored = run(['secure', empty, ...SECURE, '--json'], seedContributionQueue);
    const doc = document(stored);
    const findings = counted(doc);
    expect(findings).toBeGreaterThan(0);
    expect(doc.verdict).toBeNull();
    expect(doc.outboundWithheld).toEqual({ channels: ['contribution'], channelCount: 1, findingsNotSent: findings });
    for (const r of [flag, stored]) {
      expect(r.requests).toEqual([]);
      expect(withheldLines(r)).toEqual([
        `${NOTHING_SENT} Withheld: contribution (1 channel). Findings not sent: ${findings}. Scan the directory that holds the project files to publish.`,
      ]);
      expect(r.status).toBe(2);
    }
    // Nothing was put aside for a later run to send either: the queue holds
    // the nine events of another tool it was seeded with, and the flag's run
    // made no queue.
    expect(queuedEvents(stored)).toHaveLength(9);
    expect(fs.existsSync(path.join(flag.home, '.opena2a', 'contribute-queue.json'))).toBe(false);
  });

  it('with --publish too, both channels are named and counted on one line', () => {
    const r = run(['secure', empty, ...SECURE, '--publish', '--contribute', '--json']);
    const doc = document(r);
    expect(doc.outboundWithheld).toEqual({
      channels: ['--publish', 'contribution'],
      channelCount: 2,
      findingsNotSent: counted(doc),
    });
    expect(withheldLines(r)).toHaveLength(1);
    expect(withheldLines(r)[0]).toContain(`Withheld: --publish, contribution (2 channels). Findings not sent: ${counted(doc)}.`);
    expect(r.requests).toEqual([]);
    expect(r.status).toBe(2);
  });

  it('the text report counts every channel the run asked for', () => {
    const r = run(['secure', empty, ...SECURE, '--publish', '--registry-report', '--ci-publish', '--contribute']);
    expect(withheldLines(r)).toHaveLength(1);
    expect(withheldLines(r)[0]).toMatch(
      /Withheld: --registry-report, --publish, --ci-publish, contribution \(4 channels\)\. Findings not sent: [1-9]\d*\. /,
    );
    expect(r.requests).toEqual([]);
    expect(r.status).toBe(2);
  });

  it('control: the same runs over a directory with one read file contribute, and carry no withheld record', () => {
    const flag = run(['secure', oneFile, ...SECURE, '--contribute']);
    const stored = run(['secure', oneFile, ...SECURE, '--json'], seedContributionQueue);
    const doc = document(stored);
    expect(doc.verdict).toBe('warn');
    expect(doc).not.toHaveProperty('outboundWithheld');
    // The stored setting's run sent its one event and left the seeded queue.
    const event = contributedEvent(stored);
    expect(event.scanSummary.low + event.scanSummary.medium).toBe(counted(doc));
    expect(bodies(flag, CONTRIBUTE_ROUTE)).toHaveLength(1);
    for (const r of [flag, stored]) {
      for (const body of bodies(r, CONTRIBUTE_ROUTE)) {
        expect(localPathsIn(body, [scratch, oneFile, r.cwd, r.home])).toEqual([]);
      }
      expect(r.stderr).not.toContain('nothing sent');
      expect(r.status).toBe(0);
    }
  });
});

describe('secure --version-id over a directory its checks read no file in', { timeout: 600_000 }, () => {
  const SECURE = ['--no-machine-posture', '--static-only', '--version-id', 'version-from-the-test', '--registry-key', 'FAKE-registry-key'];

  it('sends no request, names the version report with both numbers, and exits 2', () => {
    // The number of findings, from the same run with no channel asked for.
    const findings = counted(document(run(['secure', empty, '--no-machine-posture', '--static-only', '--json'])));
    expect(findings).toBeGreaterThan(0);
    const r = run(['secure', empty, ...SECURE]);
    expect(r.requests).toEqual([]);
    expect(withheldLines(r)).toEqual([
      `${NOTHING_SENT} Withheld: --version-id (1 channel). Findings not sent: ${findings}. Scan the directory that holds the project files to publish.`,
    ]);
    expect(r.status).toBe(2);
  });

  it('control: the same run over a directory with one read file sends the one version report', () => {
    const r = run(['secure', oneFile, ...SECURE]);
    expect(bodies(r, VERSION_ROUTE)).toHaveLength(1);
    expect(r.requests.map((q) => `${q.method} ${q.url.split('?')[0]}`)).toEqual([VERSION_ROUTE]);
    expect(r.stderr).not.toContain('nothing sent');
    expect(r.status).toBe(0);
  });
});

describe('secure over a tree with an input it could not read', { timeout: 600_000 }, () => {
  let partial = '';
  const lockedFile = () => path.join(partial, 'locked.js');

  beforeAll(() => {
    partial = path.join(scratch, 'partly-read-target');
    fs.mkdirSync(partial);
    fs.writeFileSync(path.join(partial, 'package.json'), '{"name":"partly-read","version":"1.0.0"}\n');
    fs.writeFileSync(lockedFile(), 'module.exports = 1;\n');
    fs.chmodSync(lockedFile(), 0o000);
  });

  afterAll(() => {
    try { fs.chmodSync(lockedFile(), 0o600); } catch { /* already removed */ }
  });

  it('counts what it held back on the same line and in the same record', () => {
    expect(() => fs.readFileSync(lockedFile())).toThrow(/EACCES/);
    const r = run(['secure', partial, '--no-machine-posture', '--static-only', '--publish', '--contribute', '--json']);
    const doc = document(r);
    const findings = counted(doc);
    expect(findings).toBeGreaterThan(0);
    // This run read a file, so it keeps its band; it sends nothing because of the unread input.
    expect(doc.coverage).not.toHaveProperty('noFileRead');
    expect(doc.verdict).toBe('warn');
    expect(doc.outboundWithheld).toEqual({ channels: ['--publish', 'contribution'], channelCount: 2, findingsNotSent: findings });
    expect(withheldLines(r)).toEqual([
      'Registry: nothing sent — 1 input was discovered and not read (SCAN-UNREAD-001 above), so the score is an upper bound, not a measurement. '
      + `Withheld: --publish, contribution (2 channels). Findings not sent: ${findings}. Make those inputs readable and re-run to publish.`,
    ]);
    expect(r.requests).toEqual([]);
    expect(r.status).toBe(2);
  });

  // The stored setting is on and the semantic layer runs, so a run that reads
  // a file holds classification statistics it sends when it settles.
  describe('under the stored contribution setting, with the semantic layer', () => {
    const SECURE = ['--no-machine-posture'];
    const UNREAD = 'Registry: nothing sent — 1 input was discovered and not read (SCAN-UNREAD-001 above), so the score is an upper bound, not a measurement.';

    it('an empty directory held no statistics: the contribution alone is named, and nothing is sent', () => {
      const text = run(['secure', empty, ...SECURE], seedContributionQueue);
      const json = run(['secure', empty, ...SECURE, '--json'], seedContributionQueue);
      const doc = document(json);
      const findings = counted(doc);
      expect(doc.outboundWithheld).toEqual({ channels: ['contribution'], channelCount: 1, findingsNotSent: findings });
      for (const r of [text, json]) {
        expect(withheldLines(r)).toEqual([
          `${NOTHING_SENT} Withheld: contribution (1 channel). Findings not sent: ${findings}. Scan the directory that holds the project files to publish.`,
        ]);
        expect(r.requests).toEqual([]);
        expect(r.status).toBe(2);
      }
    });

    it('the tree with the unread input names the statistics it held, last, and sends nothing', () => {
      expect(() => fs.readFileSync(lockedFile())).toThrow(/EACCES/);
      const text = run(['secure', partial, ...SECURE], seedContributionQueue);
      const json = run(['secure', partial, ...SECURE, '--json'], seedContributionQueue);
      const doc = document(json);
      const findings = counted(doc);
      expect(doc.outboundWithheld).toEqual({
        channels: ['contribution', 'classification telemetry'],
        channelCount: 2,
        findingsNotSent: findings,
      });
      for (const r of [text, json]) {
        expect(withheldLines(r)).toEqual([
          `${UNREAD} Withheld: contribution, classification telemetry (2 channels). Findings not sent: ${findings}. Make those inputs readable and re-run to publish.`,
        ]);
        expect(r.requests).toEqual([]);
        expect(r.status).toBe(2);
      }
      // Nothing was put aside for a later run to send either.
      expect(queuedEvents(text)).toHaveLength(9);
      expect(queuedEvents(json)).toHaveLength(9);
    });

    it('control: the same tree with every file readable sends the statistics, and prints no such line', () => {
      const readable = path.join(scratch, 'all-read-target');
      fs.mkdirSync(readable);
      fs.writeFileSync(path.join(readable, 'package.json'), fs.readFileSync(path.join(partial, 'package.json')));
      fs.writeFileSync(path.join(readable, 'locked.js'), 'module.exports = 1;\n');
      const text = run(['secure', readable, ...SECURE], seedContributionQueue);
      const json = run(['secure', readable, ...SECURE, '--json'], seedContributionQueue);
      expect(document(json)).not.toHaveProperty('outboundWithheld');
      for (const r of [text, json]) {
        expect(bodies(r, STATS_ROUTE).length).toBeGreaterThanOrEqual(1);
        expect(r.stderr).not.toContain('nothing sent');
        expect(r.status).toBe(0);
      }
    });
  });
});

describe('check --json over a tree whose every file is unreadable', { timeout: 600_000 }, () => {
  const NAMES = ['index.js', 'package.json'];
  let locked = '';

  beforeAll(() => {
    locked = path.join(scratch, 'locked-target');
    fs.mkdirSync(locked);
    fs.writeFileSync(path.join(locked, 'index.js'), 'module.exports = 1;\n');
    fs.writeFileSync(path.join(locked, 'package.json'), '{"name":"locked","version":"1.0.0"}\n');
    for (const name of NAMES) fs.chmodSync(path.join(locked, name), 0o000);
  });

  afterAll(() => {
    for (const name of NAMES) {
      try { fs.chmodSync(path.join(locked, name), 0o600); } catch { /* already removed */ }
    }
  });

  it('carries no verdict, exits 2, and names and counts the inputs it could not read', () => {
    // The premise: this process cannot read either file.
    for (const name of NAMES) expect(() => fs.readFileSync(path.join(locked, name))).toThrow(/EACCES/);

    const r = run(['check', locked, '--json']);
    const doc = document(r);
    expect(doc.verdict).toBeNull();
    expect(doc.exitCode).toBe(2);
    expect(r.status).toBe(2);
    expect(doc.measured).toBe(false);
    expect(doc.coverage.noFileRead).toBe(true);
    expect(doc.coverage.unreadableInputs).toEqual({ count: 2, codes: { EACCES: 2 }, directories: 0 });
    expect(doc.coverage).toMatchObject({ measured: false, examined: 0, total: 2, unit: 'file' });
    const unread = (doc.findings as Array<{ checkId: string; file?: string; passed: boolean }>)
      .filter((f) => f.checkId === 'SCAN-UNREAD-001');
    expect(unread.map((f) => f.file).sort()).toEqual(NAMES);
    expect(unread.every((f) => f.passed === false)).toBe(true);
    expect(r.requests).toEqual([]);
  });
});
