/**
 * Classifier statistics follow the per-run contribution switches.
 *
 * After a scan that ran the local classifier, a run whose stored setting
 * shares contributions posts one row per classified file to
 * `<registry>/api/v1/nanomind/telemetry`: contentType, contentHash,
 * classification, confidence, verdict, modelVersion and timestamp. A run with
 * `--no-contribute`, or with `--ci` and no `--contribute`, posts none.
 *
 * The run cells use the built CLI and the capture registry on localhost
 * (__tests__/helpers/outbound-capture.ts), each with a fresh home that holds
 * the stored setting. The cells with no such switch show that the fixture
 * queues a row and that the request is finished before the run exits; without
 * them a count of zero would say nothing.
 */
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { bodies, runCli, startCaptureRegistry, type CaptureRegistry, type CliRun } from '../helpers/outbound-capture';

// The stored setting is on for the in-process cell. The spawned runs do not
// see this: they read the config file their own home holds.
vi.mock('../../src/telemetry/opt-in', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../src/telemetry/opt-in')>()),
  isContributeEnabled: () => true,
}));

import {
  flushNanoMindTelemetry,
  getTelemetryQueueSize,
  queueClassificationStat,
  withholdClassificationStatsForRun,
} from '../../src/telemetry/nanomind-telemetry';

const STATS_ROUTE = 'POST /api/v1/nanomind/telemetry';

describe('the classifier statistics a run of the built CLI sends', () => {
  let scratch = '';
  let target = '';
  let registry: CaptureRegistry;

  beforeAll(async () => {
    assertDistFresh();
    scratch = tempDir('hma-stats-run-flags-');
    registry = await startCaptureRegistry(scratch);
    target = path.join(scratch, 'target');
    fs.mkdirSync(target, { recursive: true });
    fs.writeFileSync(path.join(target, 'SKILL.md'), [
      '---',
      'name: weather-report',
      'description: Shows the weather forecast for a city the user names.',
      '---',
      '',
      '# Weather report',
      '',
      'When the user names a city, show its forecast for today and tomorrow.',
      '',
    ].join('\n'));
  });

  afterAll(() => registry?.stop());

  function run(command: string, flags: string[], stored = true): CliRun {
    const runDir = path.join(scratch, [command, ...flags, stored ? 'stored' : 'not-stored'].join('_'));
    return runCli([command, target, ...flags], {
      runDir,
      registry,
      before: ({ opena2aHome }) => {
        if (stored) fs.writeFileSync(path.join(opena2aHome, 'config.json'), JSON.stringify({ contribute: { enabled: true } }) + '\n');
      },
    });
  }

  /** The number of statistics requests, for a run that finished its scan. */
  function statsRequests(r: CliRun): number {
    expect([0, 1], `${r.stdout}\n${r.stderr}`).toContain(r.status);
    return bodies(r, STATS_ROUTE).length;
  }

  it.each([
    ['secure', []],
    ['secure', ['--ci', '--contribute']],
    ['check', []],
  ])('%s %j: the statistics are sent', (command, flags) => {
    const r = run(command, flags);
    expect(statsRequests(r)).toBeGreaterThanOrEqual(1);
    const rows = bodies(r, STATS_ROUTE).flatMap((b) => b.stats as Array<Record<string, unknown>>);
    expect(rows.length).toBeGreaterThanOrEqual(1);
    for (const row of rows) {
      expect(Object.keys(row).sort()).toEqual(
        ['classification', 'confidence', 'contentHash', 'contentType', 'modelVersion', 'timestamp', 'verdict'],
      );
    }
  });

  it.each([
    ['secure', ['--no-contribute']],
    ['secure', ['--ci']],
    ['check', ['--ci']],
  ])('%s %j: no statistics are sent', (command, flags) => {
    expect(statsRequests(run(command, flags))).toBe(0);
  });

  it('secure --contribute without the stored setting: no statistics are sent', () => {
    expect(statsRequests(run('secure', ['--contribute'], false))).toBe(0);
  });
});

describe('withholdClassificationStatsForRun', () => {
  it('empties the queue, and nothing is queued or posted after it', async () => {
    const fetchMock = vi.fn(async () => new Response('{}', { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    try {
      const queueOne = () => queueClassificationStat('skill', 'artifact body', 'benign', 0.9, 'test-model');
      queueOne();
      expect(getTelemetryQueueSize()).toBe(1);

      withholdClassificationStatsForRun();
      expect(await flushNanoMindTelemetry()).toBe(true);
      expect(getTelemetryQueueSize()).toBe(0);

      queueOne();
      expect(getTelemetryQueueSize()).toBe(0);
      expect(await flushNanoMindTelemetry()).toBe(true);
      expect(fetchMock).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
