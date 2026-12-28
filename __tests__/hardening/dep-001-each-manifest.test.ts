/**
 * #1225 — DEP-001 holds each `package.json` in the scanned tree to a lock file.
 *
 * The check read the root manifest alone and reported `package-lock.json`, a
 * path with no directory, and no fix. It now names each manifest that has no
 * lock file, with a command that writes one, and passes when every manifest
 * has one: beside it, or, for a workspace member, in the lock file its
 * workspace root keeps.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { SecurityFinding } from '../../src/hardening/security-check';
import { assertDistFresh, BUILT_CLI as CLI } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';

const MANIFEST = '{"name":"fixture","version":"1.0.0"}\n';
const LOCK = '{"name":"fixture","version":"1.0.0","lockfileVersion":3,"packages":{}}\n';

function makeTree(files: Record<string, string>): string {
  const dir = tempDir('hma-dep001-each-');
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}

/** The DEP-001 records of the check itself, before any filter of the scan. */
async function dep001(dir: string): Promise<SecurityFinding[]> {
  const drafts: SecurityFinding[] = await (new HardeningScanner() as any).checkDependencySecurity(dir, false);
  return drafts.filter((f) => f.checkId === 'DEP-001');
}

/** The manifests the check reports, asserting each record is the MEDIUM finding with a fix. */
async function reported(files: Record<string, string>): Promise<string[]> {
  const records = await dep001(makeTree(files));
  const failing = records.filter((f) => f.passed === false);
  for (const f of failing) {
    expect(f.severity).toBe('medium');
    expect(f.fix, `${f.file} has no fix`).toContain('npm install --package-lock-only --ignore-scripts');
  }
  // One verdict: findings, or a single record that is not one.
  if (failing.length === 0) expect(records).toHaveLength(1);
  else expect(records).toHaveLength(failing.length);
  return failing.map((f) => f.file as string);
}

describe('DEP-001 on each package.json in the tree', () => {
  it('passes a tree whose only package.json is below the root with its lock file beside it', async () => {
    const [f, ...rest] = await dep001(makeTree({
      'README.md': '# vectors\n', 'jcs-vectors/ts/package.json': MANIFEST, 'jcs-vectors/ts/package-lock.json': LOCK,
    }));
    expect(rest).toEqual([]);
    expect(f.passed).toBe(true);
    expect(f.notApplicable).toBeUndefined();
  });

  it('names the manifest below the root that has no lock file, with its path and a fix command', async () => {
    const [f, ...rest] = await dep001(makeTree({ 'jcs-vectors/ts/package.json': MANIFEST }));
    expect(rest).toEqual([]);
    expect(f).toMatchObject({ passed: false, severity: 'medium', file: 'jcs-vectors/ts/package.json' });
    expect(f.fix).toContain('`npm install --package-lock-only --ignore-scripts --prefix jcs-vectors/ts`');
  });

  it('reports the root manifest with a fix, whatever lock files are below it', async () => {
    const [f, ...rest] = await dep001(makeTree({ 'package.json': MANIFEST, 'a/package.json': MANIFEST, 'a/package-lock.json': LOCK }));
    expect(rest).toEqual([]);
    expect(f).toMatchObject({ passed: false, severity: 'medium', file: 'package.json' });
    expect(f.fix).toContain('--prefix .`');
  });

  it('reports one finding for each manifest without a lock file, and a lock file above it that does not record it is not its lock file', async () => {
    expect(await reported({
      'package.json': MANIFEST, 'package-lock.json': LOCK,
      'a/package.json': MANIFEST, 'b/package.json': MANIFEST,
      'c/package.json': MANIFEST, 'c/yarn.lock': '# yarn lockfile v1\n',
      'd/package.json': MANIFEST, 'd/pnpm-lock.yaml': "lockfileVersion: '9.0'\n",
    })).toEqual(['a/package.json', 'b/package.json']);
  });

  it('reads a manifest under any directory name and at any depth', async () => {
    const deep = `${Array.from({ length: 30 }, () => 'd').join('/')}/package.json`;
    const paths = ['.hidden/package.json', '.hackmyagent-backup/x/package.json', 'build/package.json', deep, 'dist/package.json', 'examples/package.json', 'test/fixtures/package.json', 'vendor/package.json'];
    expect((await reported(Object.fromEntries(paths.map((p) => [p, MANIFEST])))).sort()).toEqual([...paths].sort());
  });

  it('holds an installed package to the lock file of the package that installed it', async () => {
    expect(await reported({ 'package.json': MANIFEST, 'package-lock.json': LOCK, 'node_modules/dep/package.json': MANIFEST })).toEqual([]);
  });
});

describe('DEP-001 on workspace members', () => {
  const NPM_LOCK = JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'packages/a': { version: '1.0.0' }, 'node_modules/a': { resolved: 'packages/a', link: true } } });
  const PNPM_LOCK = "lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n\n  packages/a:\n    dependencies:\n      x:\n        version: 1.0.0\n\n  'packages/@s/b': {}\n\npackages:\n\n  lone:\n    resolution: {}\n";
  const root = (workspaces: unknown) => JSON.stringify({ name: 'root', private: true, workspaces });

  it('npm: a member the root lock file records passes, and the record names it and the lock file', async () => {
    const files = { 'package.json': root(['packages/*']), 'package-lock.json': NPM_LOCK, 'packages/a/package.json': MANIFEST };
    const [f, ...rest] = await dep001(makeTree(files));
    expect(rest).toEqual([]);
    expect(f.passed).toBe(true);
    expect(f.message).toContain('packages/a/package.json by package-lock.json');
    expect(await reported({ ...files, 'packages/new/package.json': MANIFEST, 'lone/package.json': MANIFEST }))
      .toEqual(['lone/package.json', 'packages/new/package.json']);
  });

  it('pnpm: a member listed under importers passes, a name under another key does not', async () => {
    expect(await reported({
      'mono/package.json': MANIFEST, 'mono/pnpm-lock.yaml': PNPM_LOCK, 'mono/packages/a/package.json': MANIFEST,
      'mono/packages/@s/b/package.json': MANIFEST, 'mono/lone/package.json': MANIFEST,
    })).toEqual(['mono/lone/package.json']);
  });

  it('Yarn: a member the workspaces patterns name passes, any other manifest does not', async () => {
    for (const workspaces of [['./packages/*', 'libs/**', '!libs/old'], { packages: ['packages/*', 'libs/**', '!libs/old'] }]) {
      expect(await reported({
        'package.json': root(workspaces), 'yarn.lock': '# yarn lockfile v1\n', 'packages/a/package.json': MANIFEST,
        'libs/x/y/package.json': MANIFEST, 'libs/old/package.json': MANIFEST, 'packages/a/sub/package.json': MANIFEST, 'lone/package.json': MANIFEST,
      })).toEqual(['libs/old/package.json', 'lone/package.json', 'packages/a/sub/package.json']);
    }
  });

  it('a workspace root with no lock file is reported with each of its members', async () => {
    expect(await reported({ 'package.json': root(['packages/*']), 'packages/a/package.json': MANIFEST }))
      .toEqual(['package.json', 'packages/a/package.json']);
  });

  it('a lock file that does not parse records no member', async () => {
    expect(await reported({ 'package.json': root(['packages/*']), 'package-lock.json': '{', 'packages/a/package.json': MANIFEST }))
      .toEqual(['packages/a/package.json']);
  });
});

describe('DEP-001 on an entry it cannot read', () => {
  // A link to itself: the read fails with ELOOP whoever runs the test.
  it('gives no verdict on an unread manifest or lock file, and still reports the others', async () => {
    const dir = makeTree({ 'a/package.json': MANIFEST, 'a/package-lock.json': LOCK, 'b/README.md': 'b\n' });
    fs.symlinkSync('package.json', path.join(dir, 'b/package.json'));
    expect(await dep001(dir)).toEqual([]);

    const locks = makeTree({ 'a/package.json': MANIFEST });
    fs.symlinkSync('package-lock.json', path.join(locks, 'a/package-lock.json'));
    expect(await dep001(locks)).toEqual([]);
    fs.mkdirSync(path.join(locks, 'c'));
    fs.writeFileSync(path.join(locks, 'c/package.json'), MANIFEST);
    expect((await dep001(locks)).map((f) => f.file)).toEqual(['c/package.json']);
  });

  it('a FIFO named as a lock file is not one, and does not hold the scan', async () => {
    const dir = makeTree({ 'a/package.json': MANIFEST });
    expect(spawnSync('mkfifo', [path.join(dir, 'a/package-lock.json')]).status).toBe(0);
    expect((await dep001(dir)).map((f) => f.file)).toEqual(['a/package.json']);
  }, 20_000);
});

describe('secure on a tree with manifests below the root (CLI)', { timeout: 120_000 }, () => {
  beforeAll(assertDistFresh);

  function run(cmd: string, args: string[], home: string) {
    return spawnSync(cmd, args, {
      encoding: 'utf8', cwd: os.tmpdir(),
      env: { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: home, TMPDIR: process.env.TMPDIR ?? '/tmp', NO_COLOR: '1', OPENA2A_TELEMETRY: 'off' },
    });
  }
  const FLAGS = ['--ci', '--static-only', '--no-machine-posture'];

  it('prints a Verify and a Fix that run from another directory, and the fix settles the finding without running a script', () => {
    const home = tempDir('hma-dep001-home-');
    const dir = makeTree({ 'my pkg/package.json': JSON.stringify({ name: 'p', version: '1.0.0', scripts: { preinstall: 'touch ran', install: 'touch ran' } }) });
    const out = run(process.execPath, [CLI, 'secure', dir, ...FLAGS, '--verbose'], home).stdout;
    const block = out.slice(out.indexOf('Dependency Lock File\n'));
    expect(block, out).toMatch(/^Dependency Lock File\n\s*│ my pkg\/package\.json\n/);
    const verify = /Verify: (test -e .*)/.exec(block)?.[1] as string;
    expect(run('sh', ['-c', verify], home).stdout).toBe('package-lock.json absent\n');
    const fix = /Fix: Run `(npm install [^`]*)`/.exec(block)?.[1] as string;
    expect(fix).toContain(path.join(dir, 'my pkg'));
    const fixed = run('sh', ['-c', `npm_config_offline=true ${fix}`], home);
    expect(fixed.status, fixed.stderr).toBe(0);
    expect(fs.readdirSync(path.join(dir, 'my pkg')).sort()).toEqual(['package-lock.json', 'package.json']);
    expect(run('sh', ['-c', verify], home).stdout).toBe('');
    const doc = JSON.parse(run(process.execPath, [CLI, 'secure', dir, ...FLAGS, '--json'], home).stdout);
    expect(doc.allFindings.filter((f: SecurityFinding) => f.checkId === 'DEP-001').map((f: SecurityFinding) => f.passed)).toEqual([true]);
  });

  it('a path rule sets aside the manifest it names, says so, and leaves the other reported', () => {
    const home = tempDir('hma-dep001-home-');
    const dir = makeTree({ '.hmaignore': 'a/\n', 'a/package.json': MANIFEST, 'b/package.json': MANIFEST });
    const doc = JSON.parse(run(process.execPath, [CLI, 'secure', dir, ...FLAGS, '--json'], home).stdout);
    const files = (list: SecurityFinding[]) => list.filter((f) => f.checkId === 'DEP-001').map((f) => f.file);
    expect(files(doc.findings)).toEqual(['b/package.json']);
    expect(doc.outOfScope).toEqual([expect.objectContaining({ checkId: 'DEP-001', count: 1, suppressedBy: 'hmaignore-path' })]);
    expect(doc.hmaignore.rules).toEqual([
      expect.objectContaining({ rule: 'a/', excluded: [{ checkId: 'DEP-001', severity: 'medium', file: 'a/package.json' }] }),
    ]);
  });
});
