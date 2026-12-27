/**
 * AGENT-CRED-001, a root prompt file whose name is not in the usual case, and
 * an ignore entry of the person who runs the scan that names that file.
 *
 * The finding names the file as it is spelled on disk (#920). The person's
 * path entries are compared with that name, so each test here writes one root
 * prompt file in another case and holds four things:
 *
 *   - with no entry, the finding is reported under the name on disk, at
 *     medium severity;
 *   - an entry in the spelling on disk sets the finding aside, and the result
 *     names the finding, the count and the entry;
 *   - an entry in another spelling sets nothing aside: the finding is reported
 *     as it is with no entry, and the result lists the entry with no match;
 *   - an ignore file the scan was told not to read decides nothing.
 *
 * The three routes are a whole-path entry, a `<path>:AGENT-CRED-001` entry and
 * the `ignorePaths` setting.
 *
 * A probe says whether the temporary folder tells `Probe.txt` from
 * `probe.TXT`, and prints the answer. Each tree holds one prompt file, and
 * for one file the expectations are the same on both kinds of file system, so
 * every test runs on both. The same cases run in
 * agent-cred-001-root-name-case-ignore-case-sensitive.test.ts with the root
 * probe answering as a case-sensitive file system does on every host.
 *
 * These are execution tests against the real scanner and the built CLI.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { HardeningScanner, type ScanOptions } from '../../src/hardening/scanner';
import type { ScanResult } from '../../src/hardening/security-check';
import { assertDistFresh, BUILT_CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

/** Grants shell access and says nothing about protecting credentials. */
const PROMPT = '# Agent\n\nYou may run any shell command the user asks for.\n';

/** [name on disk, the same name in its usual spelling]. */
const NAMES: Array<[string, string]> = [
  ['soul.md', 'SOUL.md'],
  ['claude.md', 'CLAUDE.md'],
  ['System-Prompt.md', 'system-prompt.md'],
  ['SYSTEM-PROMPT.TXT', 'system-prompt.txt'],
];

const ROW = {
  checkId: 'AGENT-CRED-001',
  name: 'No credential output protection in system prompt',
  category: 'agent-credential',
  severity: 'medium',
  count: 1,
};

/** Whether the temporary folder tells letter case apart; set by the probe. */
let tellsCaseApart: boolean;

beforeAll(() => {
  const probe = tempDir('hma-cred-case-probe-');
  fs.writeFileSync(path.join(probe, 'Probe.txt'), 'probe\n');
  tellsCaseApart = !fs.existsSync(path.join(probe, 'probe.TXT'));
  process.stderr.write(
    `file system probe: ${probe} ${tellsCaseApart ? 'tells letter case apart' : 'does not tell letter case apart'}`
      + ` (Probe.txt written, probe.TXT ${tellsCaseApart ? 'not found' : 'found'})\n`,
  );
});

/** A tree holding one root prompt file, and the person's ignore file if given. */
function project(onDisk: string, hmaignore?: string): string {
  const dir = tempDir('hma-cred-case-');
  fs.writeFileSync(path.join(dir, onDisk), PROMPT);
  if (hmaignore !== undefined) fs.writeFileSync(path.join(dir, '.hmaignore'), hmaignore);
  // The tree holds the prompt under one name only, spelled as written.
  expect(fs.readdirSync(dir).filter((n) => n !== '.hmaignore')).toEqual([onDisk]);
  return dir;
}

function scan(targetDir: string, options: Partial<ScanOptions> = {}): Promise<ScanResult> {
  return new HardeningScanner().scan({ targetDir, autoFix: false, ...options });
}

/** The AGENT-CRED-001 findings the result reports: [file, severity]. */
const reported = (result: ScanResult) =>
  result.findings
    .filter((f) => f.checkId === 'AGENT-CRED-001' && f.passed === false)
    .map((f) => [f.file, f.severity]);

/** The rows that say AGENT-CRED-001 was set aside, from both records. */
const rows = (result: ScanResult) =>
  [...(result.outOfScope ?? []), ...(result.suppressed ?? [])].filter((r) => r.checkId === 'AGENT-CRED-001');

/** Each ignore entry, and the AGENT-CRED-001 findings the result says it set aside. */
const entries = (result: ScanResult) =>
  (result.hmaignore?.rules ?? []).map((r) => ({
    line: r.line,
    rule: r.rule,
    channel: r.channel,
    setAside: (r.excluded ?? []).filter((e) => e.checkId === 'AGENT-CRED-001'),
  }));

describe('no ignore file', () => {
  it.each(NAMES)('a root %s is reported under its own name at medium severity', async (onDisk) => {
    const result = await scan(project(onDisk));

    expect(reported(result)).toEqual([[onDisk, 'medium']]);
    expect(rows(result)).toEqual([]);
    expect(result.hmaignore).toBeUndefined();
  });
});

describe('an entry in the spelling on disk', () => {
  it.each(NAMES)('whole-path entry %s: the result names the finding, the count and the entry', async (onDisk) => {
    const result = await scan(project(onDisk, `${onDisk}\n`));

    expect(reported(result)).toEqual([]);
    expect(rows(result)).toEqual([{ ...ROW, suppressedBy: 'hmaignore-path' }]);
    expect(entries(result)).toEqual([
      {
        line: 1,
        rule: onDisk,
        channel: 'hmaignore-path',
        setAside: [{ checkId: 'AGENT-CRED-001', severity: 'medium', file: onDisk }],
      },
    ]);
  });

  it.each(NAMES)('%s:AGENT-CRED-001 entry: the result names the finding, the count and the entry', async (onDisk) => {
    const entry = `${onDisk}:AGENT-CRED-001 # reviewed`;
    const result = await scan(project(onDisk, `${entry}\n`));

    expect(reported(result)).toEqual([]);
    expect(rows(result)).toEqual([{ ...ROW, suppressedBy: 'hmaignore-path-check' }]);
    // The entry names one check, so its count is this finding and no other.
    expect(result.hmaignore).toEqual({
      file: '.hmaignore',
      rules: [
        {
          line: 1,
          rule: entry,
          channel: 'hmaignore-path-check',
          path: onDisk,
          checkId: 'AGENT-CRED-001',
          reason: 'reviewed',
          matched: 1,
          excluded: [{ checkId: 'AGENT-CRED-001', severity: 'medium', file: onDisk }],
        },
      ],
      errors: [],
    });
  });

  it.each(NAMES)('ignorePaths setting %s: the result names the finding, the count and the setting', async (onDisk) => {
    const result = await scan(project(onDisk), { ignorePaths: [onDisk] });

    expect(reported(result)).toEqual([]);
    expect(rows(result)).toEqual([{ ...ROW, suppressedBy: 'ignorePaths' }]);
  });
});

describe('an entry in another spelling than the one on disk', () => {
  // Recorded from the scanner as it is today, on both kinds of file system:
  // the entry is compared with the name on disk letter for letter, so it sets
  // nothing aside, and the result lists it with no match.
  it.each(NAMES)('%s on disk, whole-path entry %s: the finding is reported and the entry set nothing aside', async (onDisk, usual) => {
    const result = await scan(project(onDisk, `${usual}\n`));

    process.stderr.write(
      `recorded: ${onDisk} on disk, entry ${usual}, file system ${tellsCaseApart ? 'tells' : 'does not tell'} letter case apart:`
        + ` reported ${JSON.stringify(reported(result))}, set aside ${JSON.stringify(rows(result))}\n`,
    );
    expect(reported(result)).toEqual([[onDisk, 'medium']]);
    expect(rows(result)).toEqual([]);
    expect(entries(result)).toEqual([{ line: 1, rule: usual, channel: 'hmaignore-path', setAside: [] }]);
  });

  it.each(NAMES)('%s on disk, entry %s:AGENT-CRED-001: the finding is reported and the entry matched nothing', async (onDisk, usual) => {
    const entry = `${usual}:AGENT-CRED-001 # reviewed`;
    const result = await scan(project(onDisk, `${entry}\n`));

    expect(reported(result)).toEqual([[onDisk, 'medium']]);
    expect(rows(result)).toEqual([]);
    expect(result.hmaignore).toEqual({
      file: '.hmaignore',
      rules: [
        {
          line: 1,
          rule: entry,
          channel: 'hmaignore-path-check',
          path: usual,
          checkId: 'AGENT-CRED-001',
          reason: 'reviewed',
          matched: 0,
        },
      ],
      errors: [],
    });
  });

  it.each(NAMES)('%s on disk, ignorePaths setting %s: the finding is reported', async (onDisk, usual) => {
    const result = await scan(project(onDisk), { ignorePaths: [usual] });

    expect(reported(result)).toEqual([[onDisk, 'medium']]);
    expect(rows(result)).toEqual([]);
  });
});

describe('an ignore file the scan was told not to read', () => {
  it.each(NAMES)('%s: entries in both spellings and a check entry set nothing aside', async (onDisk, usual) => {
    const shipped = [
      onDisk,
      usual,
      `${onDisk}:AGENT-CRED-001 # reviewed`,
      '!AGENT-CRED-001',
      '',
    ].join('\n');
    const result = await scan(project(onDisk, shipped), { readHmaIgnore: false });

    expect(reported(result)).toEqual([[onDisk, 'medium']]);
    expect(rows(result)).toEqual([]);
    expect(result.outOfScope ?? []).toEqual([]);
    expect(result.suppressed ?? []).toEqual([]);
    expect(result.hmaignore).toBeUndefined();
  });
});

describe('the built CLI', () => {
  beforeAll(assertDistFresh);

  function secure(dir: string): { status: number | null; doc: ScanResult } {
    const env: NodeJS.ProcessEnv = { ...process.env, NO_COLOR: '1', OPENA2A_TELEMETRY: 'off', HOME: tempDir('hma-cred-case-home-') };
    delete env.ANTHROPIC_API_KEY;
    const run = spawnSync(process.execPath, [BUILT_CLI, 'secure', dir, '--static-only', '--json'], {
      encoding: 'utf8', env, timeout: 180_000, maxBuffer: 64 * 1024 * 1024,
    });
    return { status: run.status, doc: JSON.parse(run.stdout.slice(run.stdout.indexOf('{'))) };
  }

  it('secure --json, no ignore file: soul.md is reported at medium severity', () => {
    const { doc } = secure(project('soul.md'));

    expect(reported(doc)).toEqual([['soul.md', 'medium']]);
    expect(rows(doc)).toEqual([]);
    expect(doc.hmaignore).toBeUndefined();
  }, 200_000);

  it('secure --json, entry soul.md:AGENT-CRED-001: the document names the finding, the count and the entry', () => {
    const { doc } = secure(project('soul.md', 'soul.md:AGENT-CRED-001 # reviewed\n'));

    expect(reported(doc)).toEqual([]);
    expect(rows(doc)).toEqual([{ ...ROW, suppressedBy: 'hmaignore-path-check' }]);
    expect(doc.hmaignore).toEqual({
      file: '.hmaignore',
      rules: [
        {
          line: 1,
          rule: 'soul.md:AGENT-CRED-001 # reviewed',
          channel: 'hmaignore-path-check',
          path: 'soul.md',
          checkId: 'AGENT-CRED-001',
          reason: 'reviewed',
          matched: 1,
          excluded: [{ checkId: 'AGENT-CRED-001', severity: 'medium', file: 'soul.md' }],
        },
      ],
      errors: [],
    });
  }, 200_000);

  it('secure --json, entry SOUL.md:AGENT-CRED-001 for soul.md on disk: the finding is reported and the entry matched nothing', () => {
    const { doc } = secure(project('soul.md', 'SOUL.md:AGENT-CRED-001 # reviewed\n'));

    expect(reported(doc)).toEqual([['soul.md', 'medium']]);
    expect(rows(doc)).toEqual([]);
    expect(doc.hmaignore).toEqual({
      file: '.hmaignore',
      rules: [
        {
          line: 1,
          rule: 'SOUL.md:AGENT-CRED-001 # reviewed',
          channel: 'hmaignore-path-check',
          path: 'SOUL.md',
          checkId: 'AGENT-CRED-001',
          reason: 'reviewed',
          matched: 0,
        },
      ],
      errors: [],
    });
  }, 200_000);
});
