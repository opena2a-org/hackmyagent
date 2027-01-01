/**
 * #588 — what `secure` settles on, and sends, over a tree with a critical
 * finding and a file that only the semantic analyzer's file walk could not
 * open.
 *
 * `sub/data.bin` is read by no check and compiled by no analyzer, so the walk
 * is the only part of the run that opens it, at the default scan depth as at
 * quick depth. With the file at mode 000 the run discovered an input it did
 * not read: it exits 2 where the readable tree exits 1, reports the critical
 * finding as before, sends the registry nothing, and prints one line naming
 * what it withheld. That is the settlement `secure` gives every unread input
 * (src/hardening/settled-outcome.ts), held here for this kind of file on each
 * flag that sends, on the contribution and on the classifier statistics.
 *
 * The same commands over the same tree with the file readable are the
 * control: they send every record, so a count of zero beside them is the
 * withhold and not a run with nothing to send.
 *
 * Hermetic: the registry is a capture server on localhost and the CLI can
 * reach no other host (__tests__/helpers/outbound-capture.ts).
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { gitFreeEnv, initThrowawayRepo } from '../helpers/throwaway-repo';
import { runCli, seedContributionQueue, startCaptureRegistry, type CaptureRegistry, type CliRun } from '../helpers/outbound-capture';

const UNREADABLE = 'sub/data.bin';
// Assembled here so no scanner of this repository reads it as a key.
const KEY = ['sk', '-proj-', 'FAKE', 'abcdefghijklmnopqrstuvwxyz0123456789ABCD'].join('');

const TOKEN = 'POST /api/v1/registry/community/request-scan-token';
const PUBLISH = 'POST /api/v1/trust/publish';
const NARRATIVE = 'POST /api/v1/trust/narrative';
const COMMUNITY = 'POST /api/v1/registry/community/scan-result';
const CI = 'POST /api/v1/registry/ci/scan-result';
const VERSION = 'POST /internal/scan-result';
const CONTRIBUTE = 'POST /api/v1/contribute';
const STATS = 'POST /api/v1/nanomind/telemetry';

interface Case {
  name: string;
  flags: string[];
  /** The records the run sends when every file is readable. */
  sent: string[];
  /** What the one line on stderr names when it sends nothing. */
  withheld: string;
}

// `--verbose`: the text report lists every finding.
const TEXT_FLAGS = ['--verbose', '--publish', '--registry-report', '--ci-publish', '--contribute'];
const CASES: Case[] = [
  {
    name: 'text output at the default depth',
    flags: TEXT_FLAGS,
    sent: [TOKEN, PUBLISH, NARRATIVE, COMMUNITY, CI, CONTRIBUTE, STATS],
    withheld: '--registry-report, --publish, --ci-publish, contribution, classification telemetry',
  },
  {
    name: 'text output at quick depth',
    flags: [...TEXT_FLAGS, '--scan-depth', 'quick'],
    sent: [TOKEN, PUBLISH, NARRATIVE, COMMUNITY, CI, CONTRIBUTE, STATS],
    withheld: '--registry-report, --publish, --ci-publish, contribution, classification telemetry',
  },
  {
    name: '--json at the default depth',
    flags: ['--json', '--publish', '--contribute'],
    sent: [TOKEN, PUBLISH, NARRATIVE, CONTRIBUTE, STATS],
    withheld: '--publish, contribution, classification telemetry',
  },
  {
    name: '--version-id at the default depth',
    flags: ['--verbose', '--version-id', 'version-from-the-test', '--registry-key', 'FAKE-registry-key', '--no-contribute'],
    sent: [VERSION],
    withheld: '--version-id',
  },
];

let registry: CaptureRegistry;
let locked = '';
const runs = new Map<string, CliRun>();

function tree(root: string): string {
  const put = (rel: string, text: string): void => {
    const file = path.join(root, rel);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, text);
  };
  put('.gitignore', 'node_modules/\n.env\n*.pem\n*.key\n');
  put('package.json', '{ "name": "walk-only-fixture", "version": "1.0.0", "private": true }\n');
  put('SKILL.md', '---\nname: weather-report\ndescription: Shows the weather forecast for a city.\n---\n\n# Weather report\n\nWhen the user names a city, show its forecast.\n');
  put('mcp.json', `${JSON.stringify({ mcpServers: { x: { command: 'node', args: ['s.js'], env: { OPENAI_API_KEY: KEY } } } })}\n`);
  put(UNREADABLE, 'ok\n');
  // `--ci-publish` sends the origin URL. No commit is made and nothing is fetched.
  initThrowawayRepo(root, false);
  execFileSync('git', ['-C', root, 'remote', 'add', 'origin', 'https://github.com/example-org/walk-only-fixture.git'], { env: gitFreeEnv(), stdio: 'ignore' });
  return root;
}

const queueOf = (home: string): string => fs.readFileSync(path.join(home, 'contribute-queue.json'), 'utf8');
const seeded = new Map<string, string>();

beforeAll(async () => {
  assertDistFresh();
  const scratch = tempDir('hma-588-outbound-');
  registry = await startCaptureRegistry(scratch);
  const readable = tree(path.join(scratch, 'readable'));
  const lockedTree = tree(path.join(scratch, 'locked'));
  locked = path.join(lockedTree, UNREADABLE);
  fs.chmodSync(locked, 0o000);
  // The premise of every case below; a user the mode does not deny (root) stops here.
  expect(() => fs.readFileSync(locked)).toThrow(/EACCES/);

  for (const [i, c] of CASES.entries()) {
    for (const [kind, target] of [['readable', readable], ['locked', lockedTree]]) {
      const key = `${c.name}|${kind}`;
      runs.set(key, runCli(['secure', target, '--no-machine-posture', ...c.flags], {
        runDir: path.join(scratch, `run-${i}-${kind}`),
        registry,
        env: { CI_SCAN_HMAC_SECRET: 'FAKE-hmac-value-for-the-capture-registry' },
        before: (dirs) => {
          seedContributionQueue(dirs);
          seeded.set(key, queueOf(dirs.opena2aHome));
        },
      }));
    }
  }
}, 900_000);

afterAll(() => {
  registry?.stop();
  if (locked) fs.chmodSync(locked, 0o644);
});

/** `METHOD /path` of every request, once each. The contribution's health probe carries no record. */
const routes = (r: CliRun): string[] =>
  [...new Set(r.requests.map((q) => `${q.method} ${q.url.split('?')[0]}`))].filter((q) => q !== 'GET /health').sort();

describe.each(CASES)('#588 secure beside a critical finding, $name', ({ name, flags, sent, withheld }) => {
  const context = (r: CliRun): string => `${r.stdout}\n${r.stderr}`;

  it('CONTROL: every file readable — exits 1 and sends each record', () => {
    const r = runs.get(`${name}|readable`)!;
    expect(r.status, context(r)).toBe(1);
    expect(routes(r), context(r)).toEqual([...sent].sort());
    expect(r.stderr).not.toContain('Registry: nothing sent');
  });

  it('a file only the walk could not open — exits 2, sends nothing and names what it withheld', () => {
    const r = runs.get(`${name}|locked`)!;
    expect(r.status, context(r)).toBe(2);
    expect(r.requests, context(r)).toEqual([]);
    const lines = r.stderr.split('\n').filter((l) => l.startsWith('Registry: nothing sent'));
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain('1 input was discovered and not read');
    // The names, their number, and the number of findings not sent (#1151).
    const n = withheld.split(', ').length;
    expect(lines[0]).toMatch(new RegExp(`Withheld: ${withheld} \\(${n} channel${n === 1 ? '' : 's'}\\)\\. Findings not sent: \\d+\\. `));
    // Nothing is queued for a later run to send either.
    expect(queueOf(r.opena2aHome)).toBe(seeded.get(`${name}|locked`));
  });

  it('the critical finding and the unread file are both in the report', () => {
    const r = runs.get(`${name}|locked`)!;
    if (!flags.includes('--json')) {
      expect(r.stdout).toMatch(/CRITICAL  Exposed Credential\n[^\n]*mcp\.json/);
      expect(r.stdout).toContain('SCAN-UNREAD-001');
      expect(r.stdout).toContain(UNREADABLE);
      return;
    }
    const body = JSON.parse(r.stdout);
    const failed = (body.findings as { checkId: string; severity: string; passed: boolean; file?: string }[]).filter((f) => !f.passed);
    expect(failed.filter((f) => f.checkId === 'CRED-001').map((f) => [f.severity, f.file])).toEqual([['critical', 'mcp.json']]);
    expect(failed.filter((f) => f.checkId === 'SCAN-UNREAD-001').map((f) => f.file)).toEqual([UNREADABLE]);
    expect(body).toMatchObject({ verdict: 'fail', exitCode: 2, measured: false });
    expect(body.coverage.unreadableInputs).toEqual({ count: 1, codes: { EACCES: 1 }, directories: 0 });
    expect(body.publish).toEqual({ success: false, attempted: false, reason: 'unmeasured' });
    // The readable tree's critical count, unchanged.
    expect(body.counts.critical).toBe(JSON.parse(runs.get(`${name}|readable`)!.stdout).counts.critical);
  });
});

/** The `secure` half of the row is read against the runs above, the `check` half against check-keeps-verdict-beside-walk-only-unread and non-candidate-unread-input-beside-critical in __tests__/cli/. */
describe('#588 docs/commands.md on an unread input beside a critical or high finding', () => {
  it('says secure still exits 2 and sends none of its records, as the runs do', () => {
    const page = fs.readFileSync(path.resolve(__dirname, '../../docs/commands.md'), 'utf8');
    const row = page.split('\n').filter((l) => l.startsWith('| `secure`, `check` |') && l.includes('SCAN-UNREAD-001'));
    expect(row).toHaveLength(1);
    expect(row[0]).toContain('When the same run also reports a critical or high finding, `secure` still exits 2, and `check` exits 1 unless it reports `NOT MEASURED`.');
    expect(row[0]).toContain('A `secure` run that exits 2 [sends no publish, report or contribution](what-leaves-your-machine.md).');
    for (const c of CASES) {
      const r = runs.get(`${c.name}|locked`)!;
      expect({ status: r.status, sent: r.requests.length }, c.name).toEqual({ status: 2, sent: 0 });
    }
  });
});
