/**
 * The `--contribute` help rows of `secure`, `scan-soul` and `detect`, and the
 * tip that offers sharing, say what a shared scan holds, field by field, and
 * name the contributor token.
 *
 * The sentences below follow the events the three commands build
 * (`secureContributionEvent`, `soulContributionEvent` and
 * `detectContributionEvent` in src/registry/submissions.ts) and the batch
 * that carries them (src/telemetry/contribute.ts): a scan of a local folder
 * is sent without a folder or project name, `secure` adds the exit code, the
 * score before clamping and the checks that were set aside, `detect` counts
 * findings by severity and no checks, and the token made on the machine is
 * sent only with the contribution setting on.
 *
 * The help is read from the built CLI, run with OPENA2A_TELEMETRY=off and a
 * home folder of its own.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as path from 'node:path';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { CONTRIBUTE_TIP_LINES } from '../../src/telemetry/opt-in';

beforeAll(assertDistFresh);

const TOKEN_SENTENCE =
  'A contributor token made on this machine is sent when the contribution setting is on, ' +
  'a fixed word in its place when it is off';

const NO_NAME_SENTENCE = 'No folder or project name is sent.';

const SECURE_ROW =
  "Share this scan's summary with the OpenA2A Registry: tool version, scan time, " +
  'check and severity counts, score, score before clamping, verdict, duration, exit code, ' +
  'and for each suppressed or out-of-scope check its id, name, category, severity, count ' +
  'and the kind of flag or ignore entry that set it aside. ' +
  `${NO_NAME_SENTENCE} ${TOKEN_SENTENCE} (overrides config; not with -b)`;

const SCAN_SOUL_ROW =
  "Share this scan's summary with the OpenA2A Registry: tool version, scan time, " +
  'check and severity counts, score, verdict and duration. ' +
  `${NO_NAME_SENTENCE} ${TOKEN_SENTENCE} (overrides config)`;

const DETECT_ROW =
  "Share this scan's summary with the OpenA2A Registry: tool version, scan time, " +
  'severity counts, score, verdict and duration. ' +
  `${NO_NAME_SENTENCE} ${TOKEN_SENTENCE} (overrides config)`;

const TIP_SENTENCES = [
  'A scan of a local folder shares the tool version, scan time and duration, check counts by ' +
    'severity, score, verdict, exit code and the checks set aside, not the folder or project name.',
  'With the setting on, a contributor token made on this machine is sent too,',
];

/** Words a sentence about sharing does not use: it lists what is sent instead. */
const BANNED = [
  'anonymous',
  'anonymized',
  'anonymised',
  'prevents',
  'guarantees',
  'compliant',
  'identifies no one',
  'sees nothing sensitive',
];

/** Every run of white space as one space, so a wrapped row reads as one line. */
function oneLine(text: string): string {
  return text.replace(/\s+/g, ' ').trim();
}

function helpOf(command: string): string {
  const home = tempDir('hma-share-wording-home-');
  const res = spawnSync(process.execPath, [BUILT_CLI, command, '--help'], {
    encoding: 'utf-8',
    env: {
      ...process.env,
      HOME: home,
      OPENA2A_HOME: path.join(home, '.opena2a'),
      OPENA2A_TELEMETRY: 'off',
      NO_COLOR: '1',
    },
    timeout: 60_000,
  });
  expect(res.status).toBe(0);
  return res.stdout;
}

/**
 * The description of `--contribute` in a command's help: the row that starts
 * with the flag and every wrapped line under it, up to the next option row.
 */
function contributeRow(help: string): string {
  const lines = help.split('\n');
  const start = lines.findIndex((line) => /^ {2}--contribute\s/.test(line));
  expect(start).toBeGreaterThanOrEqual(0);
  const row = [lines[start].replace(/^ {2}--contribute\s+/, '')];
  for (const line of lines.slice(start + 1)) {
    if (/^ {2}-/.test(line) || line.trim() === '') break;
    row.push(line);
  }
  return oneLine(row.join(' '));
}

function expectNoBannedWord(text: string): void {
  const lower = text.toLowerCase();
  for (const word of BANNED) {
    expect(lower, `"${word}" in: ${text}`).not.toContain(word);
  }
}

describe('what the --contribute help says is shared', () => {
  const rows: Array<[string, string]> = [
    ['secure', SECURE_ROW],
    ['scan-soul', SCAN_SOUL_ROW],
    ['detect', DETECT_ROW],
  ];

  for (const [command, sentence] of rows) {
    it(`${command} --help lists the fields of a shared scan and names the contributor token`, () => {
      const row = contributeRow(helpOf(command));
      expect(row).toBe(sentence);
      expectNoBannedWord(row);
    });
  }
});

describe('what the sharing tip says is shared', () => {
  it('lists the fields of a shared scan and names the contributor token', () => {
    const tip = oneLine(CONTRIBUTE_TIP_LINES.join(' '));
    for (const sentence of TIP_SENTENCES) {
      expect(tip).toContain(sentence);
    }
    expectNoBannedWord(tip);
  });

  it('is the text recordScanAndMaybeShowTip returns', async () => {
    const home = tempDir('hma-share-wording-tip-');
    const saved = process.env.OPENA2A_HOME;
    process.env.OPENA2A_HOME = path.join(home, '.opena2a');
    try {
      const optIn = await import('../../src/telemetry/opt-in');
      optIn._resetBackend();
      expect(optIn.recordScanAndMaybeShowTip()).toBeNull();
      expect(optIn.recordScanAndMaybeShowTip()).toBeNull();
      expect(optIn.recordScanAndMaybeShowTip()).toBe(CONTRIBUTE_TIP_LINES.join('\n'));
      optIn._resetBackend();
    } finally {
      if (saved === undefined) delete process.env.OPENA2A_HOME;
      else process.env.OPENA2A_HOME = saved;
    }
  });
});
