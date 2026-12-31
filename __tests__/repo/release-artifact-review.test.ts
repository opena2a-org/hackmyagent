/**
 * HMA-40 — scripts/release-artifact-review.mjs, executed against tarballs
 * built to fail: red first, per check, then green.
 *
 * One poisoned tarball per blocking class in the contract (a dotfile entry, a
 * fixtures/ entry, a postinstall script, a caret on an `@opena2a/` dependency,
 * a dist/cli.js that exits 1 on `--version`, an integrity manifest that is
 * absent, and one whose `files` set omits a shipped file), each asserting the
 * script exits non-zero with THAT check and only that check failing. Then the
 * green side: a clean fixture passes 11/11, and the tarball packed from the
 * delivered tree has no failing check at all.
 *
 * The poisoned tarballs carry a dependency-free stand-in CLI rather than the
 * real dist: the poison under test is in the TARBALL SHAPE, and a stand-in
 * with no dependencies installs into the temp global prefix without touching
 * the registry, so every red row runs offline and in seconds. The real dist
 * is exercised by the delivered-tree row, which packs the repository with
 * `npm pack` exactly as the release build job does.
 *
 * BD12 rows: a check that cannot run is an ERROR — the no-dist tarball exits
 * non-zero with `precondition` in its output and zero failing checks — and
 * the census line names every check on every outcome, so a check can never
 * silently vanish from a run.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { assertDistFreshIfPresent } from '../helpers/dist-freshness';

// #285 — the delivered-tree row packs the repository, dist/ included, so a
// stale build here would review (and pass) a binary that is no longer the
// code under review.
beforeAll(assertDistFreshIfPresent);

const ROOT = path.join(__dirname, '..', '..');
const SCRIPT = path.join(ROOT, 'scripts', 'release-artifact-review.mjs');

/** Must match CHECKS in the script; the census row below asserts the correspondence. */
const CHECK_NAMES = [
  'entry-allowlist',
  'no-dotfiles',
  'no-test-paths',
  'no-lifecycle-scripts',
  'pinned-first-party',
  'smoke-version',
  'smoke-help',
  'smoke-secure-ci',
  'credential-control',
  'self-check-live',
  'audit-high',
];

let work: string;
beforeAll(() => {
  work = fs.mkdtempSync(path.join(os.tmpdir(), 'hma40-review-'));
});
afterAll(() => {
  fs.rmSync(work, { recursive: true, force: true });
});

/**
 * The stand-in CLI. It honours the exact surface the review script drives:
 * `--version`, `--help`, and `secure --ci [--format json] <dir>` with the
 * real CLI's exit-code contract (0 clean, 1 on findings) and the real JSON
 * shape (`{ findings: [{ checkId, file }] }`), plus the real CLI's startup
 * self-check: every file the shipped `dist/integrity-manifest.json` lists is
 * hashed before any command is served, a mismatch quarantines (exit 3,
 * INTEGRITY CHECK FAILED on stderr), and an absent manifest is dev-mode
 * CLEAN — which is exactly the fail-open class `self-check-live` exists to
 * catch. The credential marker is assembled at runtime so no
 * credential-shaped literal sits in this file — same idiom as
 * obstruction-disclosure.test.ts.
 */
const FIXTURE_CLI = `#!/usr/bin/env node
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const manifestPath = path.join(__dirname, 'integrity-manifest.json');
if (fs.existsSync(manifestPath)) {
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  for (const [rel, expected] of Object.entries(manifest.files || {})) {
    let actual = null;
    try {
      actual = crypto.createHash('sha256').update(fs.readFileSync(path.join(__dirname, rel))).digest('hex');
    } catch {}
    if (actual !== expected) {
      console.error('INTEGRITY CHECK FAILED: ' + rel + ' tampered');
      process.exit(3);
    }
  }
}
const a = process.argv.slice(2);
if (a[0] === '--version') { console.log('0.0.0-fixture'); process.exit(0); }
if (a[0] === '--help') { console.log('Usage: hackmyagent <command>'); process.exit(0); }
if (a[0] === 'secure') {
  const dir = a.filter((x) => !x.startsWith('--') && x !== 'json').slice(1).pop() || '.';
  const json = a.includes('--format') && a[a.indexOf('--format') + 1] === 'json';
  const marker = ['sk-', 'proj-'].join('');
  const findings = [];
  (function walk(d) {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else {
        let t = '';
        try { t = fs.readFileSync(p, 'utf8'); } catch {}
        if (t.includes(marker)) findings.push({ checkId: 'CRED-001', severity: 'critical', file: p });
      }
    }
  })(path.resolve(dir));
  if (json) console.log(JSON.stringify({ findings }));
  else console.log(findings.length + ' finding(s)');
  process.exit(findings.length ? 1 : 0);
}
process.exit(0);
`;

const BASE_PKG = {
  name: 'hackmyagent',
  version: '0.0.0-fixture',
  bin: { hackmyagent: 'dist/cli.js' },
  dependencies: {} as Record<string, string>,
};

interface FixtureManifest {
  version: string;
  files: Record<string, string>;
}

/**
 * How a tarball gets its integrity manifest. `'auto'` (the default) computes
 * it from the final file record exactly as the build script does — every
 * dist/ file hashed, the manifest itself excluded — so each poisoned row
 * stays one mutation away from the clean one. `'absent'` drops it, and a
 * mutator poisons it, which are the two `self-check-live` red classes.
 */
type ManifestMode = 'auto' | 'absent' | ((m: FixtureManifest) => FixtureManifest);

function makeTarball(
  name: string,
  files: Record<string, string>,
  manifestMode: ManifestMode = 'auto',
): string {
  const full = { ...files };
  if (manifestMode !== 'absent') {
    const hashes: Record<string, string> = {};
    for (const [p, c] of Object.entries(full)) {
      if (p.startsWith('dist/')) {
        hashes[p.slice('dist/'.length)] = createHash('sha256').update(c).digest('hex');
      }
    }
    let manifest: FixtureManifest = {
      version: JSON.parse(full['package.json']).version,
      files: hashes,
    };
    if (typeof manifestMode === 'function') manifest = manifestMode(manifest);
    full['dist/integrity-manifest.json'] = JSON.stringify(manifest);
  }
  const stage = path.join(work, `stage-${name}`);
  fs.rmSync(stage, { recursive: true, force: true });
  for (const [p, c] of Object.entries(full)) {
    const fp = path.join(stage, 'package', p);
    fs.mkdirSync(path.dirname(fp), { recursive: true });
    fs.writeFileSync(fp, c);
  }
  const out = path.join(work, `${name}.tgz`);
  execFileSync('tar', ['-czf', out, '-C', stage, 'package']);
  return out;
}

function baseFiles(): Record<string, string> {
  return {
    'package.json': JSON.stringify(BASE_PKG),
    'README.md': 'fixture\n',
    LICENSE: 'Apache-2.0\n',
    'dist/cli.js': FIXTURE_CLI,
    'dist/index.js': 'module.exports = {};\n',
  };
}

interface Review {
  status: number;
  stdout: string;
  fails: string[];
  preconditions: string[];
  census: string;
  /** Wall-clock time of the script's run. */
  ms: number;
}

/**
 * What a row may add to a run of the script: variables laid over the
 * stripped environment, arguments after the tarball, and a limit for the
 * whole run shorter than the default.
 */
interface ReviewOptions {
  env?: Record<string, string>;
  args?: string[];
  timeout?: number;
}

function review(tarball: string, opts: ReviewOptions = {}): Review {
  // npm_config_* stripped: `npm test` exports its own configuration to every
  // child, and the script's inner `npm install -g` / `npm audit` must see the
  // environment the release review job gives them, not vitest's.
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v !== undefined && !/^npm_/i.test(k)) env[k] = v;
  }
  // A row's own variables go in after the strip, so a row that names a
  // registry reaches the script's npm with it and with nothing of vitest's.
  Object.assign(env, opts.env ?? {});
  const started = Date.now();
  const r = spawnSync(process.execPath, [SCRIPT, '--tarball', tarball, ...(opts.args ?? [])], {
    encoding: 'utf8',
    env,
    timeout: opts.timeout ?? 570_000,
    maxBuffer: 64 * 1024 * 1024,
  });
  const ms = Date.now() - started;
  const stdout = r.stdout ?? '';
  return {
    status: r.status ?? -1,
    stdout,
    fails: [...stdout.matchAll(/^check (\S+): FAIL/gm)].map((m) => m[1]),
    preconditions: [...stdout.matchAll(/^check (\S+): precondition/gm)].map((m) => m[1]),
    census: /^census: (.*)$/m.exec(stdout)?.[1] ?? '',
    ms,
  };
}

/** The checks that need an answer from the registry: the five that run the installed CLI, and the audit. */
const EXECUTING_NAMES = ['smoke-version', 'smoke-help', 'smoke-secure-ci', 'credential-control', 'self-check-live'];
const REGISTRY_NAMES = [...EXECUTING_NAMES, 'audit-high'];

/** The npm this suite runs with, as an absolute path a stand-in can hand over to. */
function realNpm(): string {
  for (const dir of (process.env.PATH ?? '').split(path.delimiter)) {
    if (dir && fs.existsSync(path.join(dir, 'npm'))) return path.join(dir, 'npm');
  }
  throw new Error('no npm on PATH');
}

/**
 * A stand-in `npm` for the script to find first on PATH. It writes each call's
 * arguments as one line of `log`, runs `body` (shell), and otherwise becomes
 * the real npm with the same arguments. `exec` keeps it one process, so the
 * script's time limit ends the step itself and leaves nothing behind.
 */
function standInNpm(name: string, body: string): { pathValue: string; calls: () => string[] } {
  const dir = path.join(work, `npm-${name}`);
  fs.mkdirSync(dir, { recursive: true });
  const log = path.join(dir, 'calls.log');
  fs.writeFileSync(log, '');
  fs.writeFileSync(
    path.join(dir, 'npm'),
    `#!/bin/sh\nprintf '%s\\n' "$*" >> '${log}'\n${body}\nexec '${realNpm()}' "$@"\n`,
    { mode: 0o755 },
  );
  return {
    pathValue: `${dir}${path.delimiter}${process.env.PATH ?? ''}`,
    calls: () => fs.readFileSync(log, 'utf8').split('\n').filter(Boolean),
  };
}

function expectFullCensus(r: Review): void {
  for (const name of CHECK_NAMES) {
    expect(r.census, `census line is missing ${name}`).toContain(`${name}=`);
  }
}

describe('HMA-40: release-artifact-review over poisoned and clean tarballs', { timeout: 600_000 }, () => {
  it('HMA-40.AC3 a dotfile entry fails the review naming no-dotfiles and nothing else', () => {
    const r = review(makeTarball('dotfile', { ...baseFiles(), 'dist/.cache': 'x\n' }));
    expect(r.status).not.toBe(0);
    expect(r.fails).toEqual(['no-dotfiles']);
    expectFullCensus(r);
  });

  it('HMA-40.AC3 a fixtures/ entry fails the review naming no-test-paths and nothing else', () => {
    const r = review(makeTarball('fixtures', { ...baseFiles(), 'dist/fixtures/sample.js': 'x\n' }));
    expect(r.status).not.toBe(0);
    expect(r.fails).toEqual(['no-test-paths']);
    expectFullCensus(r);
  });

  it('HMA-40.AC3 a postinstall script fails the review naming no-lifecycle-scripts and nothing else', () => {
    const r = review(
      makeTarball('postinstall', {
        ...baseFiles(),
        'package.json': JSON.stringify({ ...BASE_PKG, scripts: { postinstall: 'echo hi' } }),
      }),
    );
    expect(r.status).not.toBe(0);
    expect(r.fails).toEqual(['no-lifecycle-scripts']);
    expectFullCensus(r);
  });

  it('HMA-40.AC3 a caret on an @opena2a/ dependency fails the review naming pinned-first-party and nothing else', () => {
    const r = review(
      makeTarball('caret', {
        ...baseFiles(),
        'package.json': JSON.stringify({
          ...BASE_PKG,
          dependencies: { '@opena2a/aim-core': '^0.1.2' },
        }),
      }),
    );
    expect(r.status).not.toBe(0);
    expect(r.fails).toEqual(['pinned-first-party']);
    expectFullCensus(r);
    // A tarball that failed static review is never executed: the smoke checks
    // must be preconditions here, not passes and not installs.
    for (const name of ['smoke-version', 'smoke-help', 'smoke-secure-ci', 'credential-control', 'self-check-live']) {
      expect(r.preconditions).toContain(name);
    }
  });

  it('HMA-40.AC3 a dist/cli.js that exits 1 on --version fails the review naming smoke-version and nothing else', () => {
    const broken = FIXTURE_CLI.replace(
      "console.log('0.0.0-fixture'); process.exit(0);",
      "console.error('version unavailable'); process.exit(1);",
    );
    expect(broken).not.toBe(FIXTURE_CLI); // the mutation applied; a no-op here would test nothing
    const r = review(makeTarball('brokenver', { ...baseFiles(), 'dist/cli.js': broken }));
    expect(r.status).not.toBe(0);
    expect(r.fails).toEqual(['smoke-version']);
    expectFullCensus(r);
  });

  it('HMA-40.AC3 an absent integrity manifest fails the review naming self-check-live and nothing else', () => {
    // The fail-open class: with the manifest absent
    // the CLI's own startup check answers dev-mode CLEAN, every smoke check
    // passes, and only self-check-live stands between that tarball and a
    // publish.
    const r = review(makeTarball('nomanifest', baseFiles(), 'absent'));
    expect(r.status).not.toBe(0);
    expect(r.fails).toEqual(['self-check-live']);
    expectFullCensus(r);
  });

  it('HMA-40.AC3 a manifest with one files key removed fails the review naming self-check-live and nothing else', () => {
    // A file the manifest does not list is a file the self-check never
    // verifies — undetectably tamperable in every install.
    const r = review(
      makeTarball('gappedmanifest', baseFiles(), (manifest) => {
        expect(manifest.files['index.js']).toBeDefined(); // the deletion below deletes something real
        delete manifest.files['index.js'];
        return manifest;
      }),
    );
    expect(r.status).not.toBe(0);
    expect(r.fails).toEqual(['self-check-live']);
    expectFullCensus(r);
  });

  it('HMA-40.AC3 a tarball with no dist/ exits non-zero with precondition in its output, and zero failing checks', () => {
    const files = baseFiles();
    delete files['dist/cli.js'];
    delete files['dist/index.js'];
    // 'absent' so nothing at all ships under dist/ — an auto manifest would
    // itself be a dist/ entry and turn this into a different class.
    const r = review(makeTarball('nodist', files, 'absent'));
    expect(r.status).not.toBe(0);
    expect(r.fails).toEqual([]);
    expect(r.stdout).toContain('precondition');
    for (const name of ['smoke-version', 'smoke-help', 'smoke-secure-ci', 'credential-control', 'self-check-live']) {
      expect(r.preconditions).toContain(name);
    }
    expectFullCensus(r);
  });

  it('HMA-40.AC2 a clean fixture passes every check and exits 0, with the whole census as pass', () => {
    // Green against the same base the red rows poison: each red row above is
    // exactly one mutation away from this run, which is what makes them
    // per-check rather than per-tarball.
    const r = review(makeTarball('clean', baseFiles()));
    expect(r.stdout).toContain('result: pass');
    expect(r.status).toBe(0);
    expect(r.fails).toEqual([]);
    expect(r.preconditions).toEqual([]);
    expectFullCensus(r);
    // The planted credential control really ran against the artifact bytes.
    expect(r.census).toContain('credential-control=pass');
    // And the tamper probe really corrupted an install and saw it quarantine.
    expect(r.census).toContain('self-check-live=pass');
  });

  it('#963 the installed CLI runs with usage telemetry off', () => {
    // The review hands the CLI an environment that replaces the caller's, so
    // no CI or test-runner marker reaches it, even in the release job. The
    // stand-in prints the OPENA2A_TELEMETRY it was given on --version, and the
    // review prints that line in the smoke-version detail.
    const reporting = FIXTURE_CLI.replace(
      "console.log('0.0.0-fixture'); process.exit(0);",
      "console.log('0.0.0-fixture OPENA2A_TELEMETRY=' + (process.env.OPENA2A_TELEMETRY || 'unset')); process.exit(0);",
    );
    expect(reporting).not.toBe(FIXTURE_CLI); // the mutation applied; a no-op here would test nothing
    const r = review(makeTarball('telemetry', { ...baseFiles(), 'dist/cli.js': reporting }));
    expect(r.stdout).toMatch(/^check smoke-version: pass \S+ --version printed 0\.0\.0-fixture OPENA2A_TELEMETRY=off /m);
  });

  it('HMA-40.AC2+AC3 the tarball packed from the delivered tree has no failing check, and exits 0 exactly when nothing was a precondition', () => {
    // `npm pack` exactly as the release build job runs it. Where a
    // precondition holds (no dist/ built, or no registry from this runner)
    // the script must report it and exit non-zero — a green that skipped a
    // check is the thing BD12 forbids — so this row accepts either a full
    // pass or a disclosed precondition, and never a FAIL.
    const packOut = execFileSync('npm', ['pack', '--pack-destination', work], {
      cwd: ROOT,
      encoding: 'utf8',
      env: Object.fromEntries(
        Object.entries(process.env).filter(([k, v]) => v !== undefined && !/^npm_/i.test(k)),
      ) as Record<string, string>,
    })
      .trim()
      .split('\n');
    const tarball = path.join(work, packOut[packOut.length - 1]);
    const r = review(tarball);
    expect(r.fails).toEqual([]);
    expectFullCensus(r);
    if (r.preconditions.length === 0) {
      expect(r.status).toBe(0);
      expect(r.stdout).toContain('result: pass');
    } else {
      // Disclosed, named, and NOT a pass.
      expect(r.status).not.toBe(0);
      expect(r.stdout).toContain('precondition');
    }
  });

  it('a registry that does not answer ends the review of the packed tree inside 60 seconds, every registry-dependent check a named precondition', () => {
    // 192.0.2.1 is in the documentation range: nothing answers there. The
    // address reaches the script's npm as npm's own registry variable, set
    // by this row after review() has stripped the variables `npm test`
    // exports. The stand-in records each npm call and hands it to the real
    // npm, so the one request is a real one and its count is on record.
    const dest = path.join(work, 'pack-silent');
    fs.mkdirSync(dest, { recursive: true });
    const packOut = execFileSync('npm', ['pack', '--pack-destination', dest], {
      cwd: ROOT,
      encoding: 'utf8',
      env: Object.fromEntries(
        Object.entries(process.env).filter(([k, v]) => v !== undefined && !/^npm_/i.test(k)),
      ) as Record<string, string>,
    })
      .trim()
      .split('\n');
    const tarball = path.join(dest, packOut[packOut.length - 1]);
    const npm = standInNpm('silent', '');
    const registryVariable = ['npm', 'config', 'registry'].join('_');
    const r = review(tarball, {
      env: { PATH: npm.pathValue, [registryVariable]: 'http://192.0.2.1/' },
      timeout: 60_000,
    });
    console.log(`review of the packed tree with a silent registry: ${(r.ms / 1000).toFixed(1)} s`);
    expect(r.ms).toBeLessThan(60_000);
    expectFullCensus(r);
    expect(r.fails).toEqual([]);
    expect(r.preconditions).toEqual(REGISTRY_NAMES);
    for (const name of REGISTRY_NAMES) {
      expect(r.stdout).toMatch(new RegExp(`^check ${name}: precondition \\S+ registry unreachable`, 'm'));
    }
    expect(r.stdout).toMatch(/^result: error /m);
    expect(r.status).toBe(2);
    // The registry was asked once, and no install or audit was started.
    const calls = npm.calls();
    expect(calls.filter((c) => /^(install|audit)\b/.test(c))).toEqual([]);
    expect(calls).toHaveLength(1);
  });

  it.each([
    { step: 'global install', hangOn: '-g', blocked: EXECUTING_NAMES },
    { step: 'lock-only install', hangOn: '--package-lock-only', blocked: ['audit-high'] },
    { step: 'npm audit', hangOn: 'audit', blocked: ['audit-high'] },
  ])('a $step ended by its own time limit is a precondition that names the step and its limit', ({ step, hangOn, blocked }) => {
    // The stand-in never returns from the one npm call that carries `hangOn`
    // and is the real npm for every other call, and the row sets the limit of
    // a registry step to 2 seconds: the step is ended by its limit with no
    // exit status and no output, over a tarball with no dependency.
    const tag = `limit-${hangOn.replace(/\W/g, '')}`;
    const npm = standInNpm(tag, `case " $* " in *" ${hangOn} "*) exec sleep 600 ;; esac`);
    const r = review(makeTarball(tag, baseFiles()), {
      env: { PATH: npm.pathValue },
      args: ['--registry-step-limit', '2'],
      timeout: 120_000,
    });
    expect(npm.calls().some((c) => ` ${c} `.includes(` ${hangOn} `))).toBe(true); // the step under test was started
    expect(r.fails).toEqual([]);
    expect(r.preconditions).toEqual(blocked);
    for (const name of blocked) {
      expect(r.stdout).toMatch(
        new RegExp(`^check ${name}: precondition \\S+ ${step} ended by its own time limit of 2 s`, 'm'),
      );
    }
    expectFullCensus(r);
    expect(r.status).toBe(2);
  });
});
