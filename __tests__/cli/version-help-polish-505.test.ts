/**
 * #505 — the version, help and citation items of the 0.30.0 walkthrough.
 *
 * Each block names the walkthrough item it measures. Items that were already
 * resolved when this file was written are pinned here too, so the list in the
 * issue has one place that shows every one of them:
 *
 *   8   version absent from ten output surfaces (`secure --ci` is the one
 *       left as it was: `--ci` text output is held without the version line
 *       by output-hygiene.test.ts)
 *   14  `secure --help` prose and option line list different formats
 *   15  `fix-all --dry-run` says "fixed", and counts differently from a run
 *   19  help cites a path that is not in the npm package
 *   20  `explain CRED-001` and `secure` name the credential command differently
 *   23  `secure --ci` prints the Machine Posture section
 *   24  `--version` writes two lines to stdout
 *
 * Item 13 (a default stated twice) is `__tests__/ui/help-defaults.test.ts`;
 * item 18 (create-skill's own output under scan-soul) is
 * `__tests__/skills/create-skill-governed-and-signed.test.ts`.
 *
 * Every cell spawns the built CLI with its own HOME, telemetry off and
 * NANOMIND_URL on a closed local port, so nothing leaves the machine.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

beforeAll(assertDistFresh);

const PKG_VERSION: string = JSON.parse(
  readFileSync(join(__dirname, '..', '..', 'package.json'), 'utf8'),
).version;

interface Run { out: string; err: string; code: number | null }

function hma(args: string[], home: string, cwd?: string): Run {
  const res = spawnSync('node', [CLI, ...args], {
    cwd,
    encoding: 'utf8',
    timeout: 170_000,
    env: {
      ...process.env,
      HOME: home,
      OPENA2A_HOME: join(home, '.opena2a'),
      NO_COLOR: '1',
      OPENA2A_TELEMETRY: 'off',
      NANOMIND_URL: 'http://127.0.0.1:9',
      REGISTRY_URL: 'http://127.0.0.1:9',
      // The suite's default of 1 turns machine-posture detection off; item
      // 23 measures it, against the HOME given here.
      OPENA2A_CORPUS_DETERMINISTIC: '0',
    },
  });
  return { out: res.stdout ?? '', err: res.stderr ?? '', code: res.status };
}

/** A tree with one credential in source: findings for every scanning command. */
function credentialFixture(): string {
  const dir = tempDir('hma-505-fx-');
  writeFileSync(join(dir, 'package.json'), '{"name":"fx","version":"1.0.0"}\n');
  writeFileSync(
    join(dir, 'index.js'),
    `const k = "sk-ant-api03-${'A'.repeat(95)}";\nconsole.log(k);\n`,
  );
  return dir;
}

/** The version line a text surface closes with, for either wording. */
const footerOf = (out: string): string | undefined =>
  out.split('\n').map((l) => l.trim()).filter(Boolean).reverse()
    .find((l) => /^(Scanned with )?hackmyagent v\d/.test(l));

describe('item 8: every text surface names the version that wrote it', () => {
  const SCANS: Array<[string, (dir: string) => string[]]> = [
    ['secure', (d) => ['secure', d]],
    ['fix-all --dry-run', (d) => ['fix-all', d, '--dry-run']],
    ['check', (d) => ['check', d]],
    ['attack --local', (d) => ['attack', '--local', d]],
  ];
  for (const [label, argv] of SCANS) {
    it(`${label} closes with "Scanned with hackmyagent v<version>"`, () => {
      const r = hma(argv(credentialFixture()), tempDir('hma-505-home-'));
      expect(footerOf(r.out), r.out.slice(-600) + r.err.slice(-600)).toMatch(
        new RegExp(`^Scanned with hackmyagent v${PKG_VERSION.replace(/\./g, '\\.')}`),
      );
    }, 180_000);
  }

  it('red-team closes with it when it writes a report', () => {
    const dir = tempDir('hma-505-rt-');
    const skill = join(dir, 'SKILL.md');
    writeFileSync(skill, '---\nname: notes\ndescription: summarises notes\n---\n\n# Notes\n\nSummarise the markdown notes the user names.\n');
    const r = hma(['red-team', skill], tempDir('hma-505-home-'));
    expect(r.out.trim().length, r.err).toBeGreaterThan(0);
    expect(footerOf(r.out)).toMatch(/^Scanned with hackmyagent v/);
  }, 180_000);

  const OTHERS: Array<[string, (dir: string) => string[]]> = [
    ['explain', () => ['explain', 'CRED-001']],
    ['rollback', (d) => ['rollback', d]],
    ['harden-soul --dry-run', (d) => ['harden-soul', d, '--dry-run']],
  ];
  for (const [label, argv] of OTHERS) {
    it(`${label} closes with "hackmyagent v<version>", not "Scanned with"`, () => {
      const r = hma(argv(credentialFixture()), tempDir('hma-505-home-'));
      const footer = footerOf(r.out);
      expect(footer, r.out.slice(-600) + r.err.slice(-600)).toBeDefined();
      expect(footer!.startsWith(`hackmyagent v${PKG_VERSION}`)).toBe(true);
    }, 180_000);
  }

  it('--ci text output stays without the line, on a new surface as on secure', () => {
    // `secure --ci` is held without the footer by output-hygiene.test.ts;
    // the commands added here follow the same rule.
    for (const cmd of ['secure', 'check']) {
      const r = hma([cmd, credentialFixture(), '--ci'], tempDir('hma-505-home-'));
      expect(r.out.length, cmd).toBeGreaterThan(0);
      expect(footerOf(r.out), cmd).toBeUndefined();
    }
  }, 240_000);

  it('a refusal that wrote nothing to stdout gets no footer', () => {
    const r = hma(['explain', 'NOTREAL-999'], tempDir('hma-505-home-'));
    expect(r.code).not.toBe(0);
    expect(r.out).toBe('');
  }, 60_000);

  it('the JSON of check and fix-all still parses, with no footer after it', () => {
    for (const argv of [['check', '--json'], ['fix-all', '--dry-run', '--json']]) {
      const [cmd, ...flags] = argv;
      const r = hma([cmd, credentialFixture(), ...flags], tempDir('hma-505-home-'));
      expect(footerOf(r.out), `${cmd} ${flags.join(' ')}`).toBeUndefined();
      expect(() => JSON.parse(r.out), `${cmd} ${flags.join(' ')}: ${r.out.slice(0, 200)}`).not.toThrow();
    }
  }, 240_000);

  it('detect --json carries hackmyagentVersion and still parses', () => {
    const r = hma(['detect', credentialFixture(), '--json'], tempDir('hma-505-home-'));
    const doc = JSON.parse(r.out) as { hackmyagentVersion?: string; scanTimestamp?: string };
    expect(doc.hackmyagentVersion?.startsWith(PKG_VERSION)).toBe(true);
    // The fields that were there are still there.
    expect(typeof doc.scanTimestamp).toBe('string');
  }, 120_000);

  it('detect --export-csv carries the version in a last column on every row', () => {
    const dir = credentialFixture();
    writeFileSync(join(dir, 'CLAUDE.md'), '# Rules\n\nBe careful.\n');
    const csv = join(tempDir('hma-505-csv-'), 'inventory.csv');
    hma(['detect', dir, '--export-csv', csv], tempDir('hma-505-home-'));
    const rows = readFileSync(csv, 'utf8').trim().split('\n');
    expect(rows[0]).toBe(
      'Hostname,Username,Scan Directory,Scan Timestamp,Asset Type,Name,Source,Transport,Capabilities,Risk,Tool Version',
    );
    expect(rows.length).toBeGreaterThan(1);
    for (const row of rows.slice(1)) {
      expect(row.split(',').pop()!.startsWith(PKG_VERSION), row).toBe(true);
    }
  }, 120_000);
});

describe('item 14: secure --help lists one set of formats', () => {
  it('the prose list and the option line name the same formats', () => {
    const help = hma(['secure', '--help'], tempDir('hma-505-home-')).out;
    const prose = help.slice(help.indexOf('Output formats (--format):'), help.indexOf('Severities:'));
    const proseFormats = [...prose.matchAll(/^ {2}([a-z]+) {2,}\S/gm)].map((m) => m[1]).sort();
    expect(proseFormats).toEqual(['asff', 'asp', 'html', 'json', 'sarif', 'text']);
    const flat = help.replace(/\s+/g, ' ');
    const optionLine = flat.slice(flat.indexOf('-f, --format <format>'), flat.indexOf('--aws-account-id'));
    for (const format of proseFormats) expect(optionLine, format).toMatch(new RegExp(`\\b${format}\\b`));
  }, 60_000);
});

describe('item 15: fix-all counts a dry run as it counts a run', () => {
  it('three credentials in one file: the same count, "fixable" before and "fixed" after', () => {
    const dry = tempDir('hma-505-fa-');
    writeFileSync(join(dry, 'mcp.json'), JSON.stringify({
      mcpServers: {
        a: {
          command: 'npx',
          args: ['-y', 'a-server'],
          env: {
            OPENAI_API_KEY: `sk-proj-${'abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQR'}`,
            ANTHROPIC_API_KEY: `sk-ant-api03-${'A'.repeat(95)}`,
            GITHUB_TOKEN: `ghp_${'abcdefghijklmnopqrstuvwxyz0123456789'}`,
          },
        },
      },
    }) + '\n');
    const real = tempDir('hma-505-fa-');
    cpSync(join(dry, 'mcp.json'), join(real, 'mcp.json'));

    const summary = (r: Run) => r.out.split('\n').find((l) => l.startsWith('Findings: ')) ?? `no summary: ${r.out.slice(-400)}`;
    const dryLine = summary(hma(['fix-all', dry, '--dry-run'], tempDir('hma-505-home-')));
    const realLine = summary(hma(['fix-all', real], tempDir('hma-505-home-')));

    expect(dryLine).toMatch(/^Findings: \d+ total \| \d+ fixable \(nothing written\)$/);
    expect(realLine).toMatch(/^Findings: \d+ total \| \d+ fixed$/);
    const counts = (line: string) => line.match(/\d+/g)!.slice(0, 2);
    expect(counts(dryLine)).toEqual(counts(realLine));
    // Non-vacuity: something was fixable, so the two counts could have differed.
    expect(Number(counts(dryLine)[1])).toBeGreaterThan(0);
  }, 240_000);
});

describe('item 19: help cites nothing the npm package does not hold', () => {
  it('no help text names a path under docs/ or a METHODOLOGY.md', () => {
    const home = tempDir('hma-505-home-');
    for (const argv of [['--help'], ['attack', '--help'], ['red-team', '--help'], ['wild', '--help'], ['eval', 'oracle', '--help']]) {
      const text = hma(argv, home).out;
      expect(text.length, argv.join(' ')).toBeGreaterThan(100);
      expect(text, argv.join(' ')).not.toMatch(/docs\/design\/|METHODOLOGY\.md/);
    }
    // What the removed citation qualified is still said.
    expect(hma(['red-team', '--help'], home).out.replace(/\s+/g, ' ')).toContain('no resilience score is reported. Exits 2');
  }, 120_000);
});

describe('item 20: explain and secure name the credential command the same way', () => {
  it('explain CRED-001 says `npx opena2a-cli protect .` on a standalone install', () => {
    const r = hma(['explain', 'CRED-001'], tempDir('hma-505-home-'));
    expect(r.code).toBe(0);
    expect(r.out).toContain('Run: npx opena2a-cli protect .');
    expect(r.out).not.toMatch(/Run: opena2a protect/);
  }, 60_000);

  it('secure prints the same spelling on the finding', () => {
    const r = hma(['secure', credentialFixture()], tempDir('hma-505-home-'));
    expect(r.out).toMatch(/npx opena2a-cli protect /);
    expect(r.out).not.toMatch(/(^|[^-\w])opena2a protect /m);
  }, 180_000);
});

describe('item 23: secure --ci prints one line for a runtime outside the target', () => {
  function homeWithRuntime(): string {
    const home = tempDir('hma-505-home-');
    mkdirSync(join(home, '.openclaw', 'skills'), { recursive: true });
    return home;
  }

  it('without --ci the Machine Posture section is printed as before', () => {
    const r = hma(['secure', credentialFixture()], homeWithRuntime());
    expect(r.out).toMatch(/── Machine Posture ─+/);
    expect(r.out).toContain("AI runtimes installed on this machine, outside this scan's target.");
    expect(r.out).toContain('Not scanned here, and not included in the score above, the findings above, or the exit code.');
    expect(r.out).toMatch(/OpenClaw\s+~\/\.openclaw/);
    expect(r.out).toMatch(/Scan it: hackmyagent secure \S+\.openclaw/);
  }, 180_000);

  it('with --ci the runtime, its place, its standing and its scan command are on one line', () => {
    const fixture = credentialFixture();
    const home = homeWithRuntime();
    const ci = hma(['secure', fixture, '--ci'], home);
    const lines = ci.out.split('\n').filter((l) => /posture/i.test(l));
    expect(lines, ci.out.slice(-800)).toHaveLength(1);
    expect(lines[0]).toContain("Machine Posture: OpenClaw at ~/.openclaw is outside this scan's target.");
    // The section's own sentence on scope, word for word.
    expect(lines[0]).toContain('Not scanned here, and not included in the score above, the findings above, or the exit code.');
    expect(lines[0]).toMatch(/Scan it: hackmyagent secure \S+\.openclaw$/);
    expect(ci.out).not.toMatch(/── Machine Posture ─+/);

    // --ci changes how the runtime is printed, and nothing about the scan:
    // the same findings, the same exit code.
    const plain = hma(['secure', fixture], home);
    const checks = (out: string) => [...out.matchAll(/Check: ([A-Z0-9-]+)/g)].map((m) => m[1]).sort();
    expect(checks(ci.out).length).toBeGreaterThan(0);
    expect(checks(ci.out)).toEqual(checks(plain.out));
    expect(ci.code).toBe(plain.code);
  }, 240_000);

  it('--json carries the same machinePosture entry with and without --ci', () => {
    const fixture = credentialFixture();
    const home = homeWithRuntime();
    const posture = (args: string[]) =>
      (JSON.parse(hma(['secure', fixture, '--json', ...args], home).out) as { machinePosture?: unknown }).machinePosture;
    expect(posture([])).toBeDefined();
    expect(posture(['--ci'])).toEqual(posture([]));
  }, 240_000);
});

describe('item 24: --version writes one line to stdout', () => {
  it('the telemetry line is on stderr', () => {
    const r = hma(['--version'], tempDir('hma-505-home-'));
    expect(r.out.trim().split('\n')).toHaveLength(1);
    expect(r.out.startsWith(`hackmyagent ${PKG_VERSION}`)).toBe(true);
    expect(r.err).toContain('Telemetry:');
  }, 60_000);
});
