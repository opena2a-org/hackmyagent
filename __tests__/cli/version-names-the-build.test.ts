/**
 * The version a build of hackmyagent reports names the commit it was built
 * from.
 *
 * `package.json` keeps the version of the last release until the next one, so
 * a build of a later commit printed the release's own version string. A build
 * with no `.git` beside `package.json` (the published package) and a build of
 * the tag `v<version>` report the bare version; a build of any other commit
 * reports `<version>+dev.<commit>`, and the same string in `--version`, in
 * the `hackmyagentVersion` of a `--json` document and in the
 * `Scanned with hackmyagent v...` footer.
 *
 * The build writes the commit into dist/integrity-manifest.json and the CLI
 * reads it there. The blocks below hold, in order: what the build records,
 * against repositories made by `git` itself; that the manifest carries it;
 * what the reader makes of the field; the built CLI, from a copy of the
 * package whose manifest is rewritten by the build's own step in each state;
 * and this checkout.
 */
import { describe, it, expect, beforeAll, vi, afterEach } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import { cpSync, copyFileSync, existsSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { delimiter, join, resolve } from 'node:path';
import { generateManifest, resolveBuildStamp, type GitRunner } from '../../src/nanomind-core/security/integrity-verifier';
import { reportedVersion, versionOfBuild } from '../../src/version';
import { assertDistFresh } from '../helpers/dist-freshness';
import { tempDir } from '../helpers/temp-dir';
import { gitFreeEnv } from '../helpers/throwaway-repo';

const REPO_ROOT = resolve(__dirname, '..', '..');
const PACKAGE_VERSION = (JSON.parse(readFileSync(join(REPO_ROOT, 'package.json'), 'utf8')) as { version: string }).version;
const STRIP_ANSI = /\x1b\[[0-9;]*m/g;

/**
 * Run git in `cwd` with an identity of its own, so no user configuration is
 * needed, and with no `GIT_*` variable: under a hook of this repository an
 * inherited `GIT_DIR` would turn these commits and tags onto it (#348).
 */
function git(cwd: string, ...args: string[]): string {
  return execFileSync(
    'git',
    ['-c', 'user.name=version-test', '-c', 'user.email=version-test@example.invalid', '-c', 'commit.gpgsign=false', '-c', 'tag.gpgsign=false', ...args],
    { cwd, encoding: 'utf8', env: gitFreeEnv(), stdio: ['ignore', 'pipe', 'pipe'] },
  ).trim();
}

/** A repository with one commit; returns that commit. */
function initRepo(dir: string): string {
  git(dir, 'init', '-q');
  return commit(dir, 'first');
}

function commit(dir: string, message: string): string {
  git(dir, 'commit', '-q', '--allow-empty', '-m', message);
  return git(dir, 'rev-parse', 'HEAD');
}

afterEach(() => {
  vi.unstubAllEnvs();
});

describe('resolveBuildStamp: what a build records about the checkout it is made from', () => {
  it('a tree with no .git beside package.json gets no stamp, and git is never run', () => {
    const dir = tempDir('hma-version-nogit-');
    const runner = vi.fn<GitRunner>(() => null);
    expect(resolveBuildStamp(dir, '1.2.3', runner)).toBeUndefined();
    expect(runner).not.toHaveBeenCalled();
    // The real runner gives the same answer.
    expect(resolveBuildStamp(dir, '1.2.3')).toBeUndefined();
  });

  it('HEAD on the lightweight tag v<version> gets no stamp', () => {
    const dir = tempDir('hma-version-light-');
    initRepo(dir);
    git(dir, 'tag', 'v1.2.3');
    expect(resolveBuildStamp(dir, '1.2.3')).toBeUndefined();
  });

  it('HEAD on the annotated tag v<version> gets no stamp', () => {
    const dir = tempDir('hma-version-annotated-');
    initRepo(dir);
    git(dir, 'tag', '-a', 'v1.2.3', '-m', 'Release 1.2.3');
    expect(git(dir, 'cat-file', '-t', 'v1.2.3')).toBe('tag');
    expect(resolveBuildStamp(dir, '1.2.3')).toBeUndefined();
  });

  it('a detached checkout of the tag gets no stamp', () => {
    const dir = tempDir('hma-version-detached-');
    initRepo(dir);
    git(dir, 'tag', '-a', 'v1.2.3', '-m', 'Release 1.2.3');
    commit(dir, 'after the release');
    git(dir, 'checkout', '-q', 'v1.2.3');
    expect(resolveBuildStamp(dir, '1.2.3')).toBeUndefined();
  });

  it('a commit after the tag is stamped with that commit', () => {
    const dir = tempDir('hma-version-after-');
    initRepo(dir);
    git(dir, 'tag', '-a', 'v1.2.3', '-m', 'Release 1.2.3');
    const head = commit(dir, 'after the release');
    expect(resolveBuildStamp(dir, '1.2.3')).toBe(`dev.${head.slice(0, 8)}`);
  });

  it('a checkout with no tag for the version is stamped with its commit', () => {
    const dir = tempDir('hma-version-untagged-');
    const head = initRepo(dir);
    expect(resolveBuildStamp(dir, '1.2.3')).toBe(`dev.${head.slice(0, 8)}`);
  });

  it('the tag of another version on HEAD does not make it the release', () => {
    const dir = tempDir('hma-version-other-tag-');
    const head = initRepo(dir);
    git(dir, 'tag', 'v1.2.2');
    git(dir, 'tag', 'v1.2.30');
    git(dir, 'tag', '1.2.3');
    expect(resolveBuildStamp(dir, '1.2.3')).toBe(`dev.${head.slice(0, 8)}`);
  });

  it('a branch named like the tag does not make it the release', () => {
    const dir = tempDir('hma-version-branch-');
    const head = initRepo(dir);
    git(dir, 'branch', 'v1.2.3');
    expect(resolveBuildStamp(dir, '1.2.3')).toBe(`dev.${head.slice(0, 8)}`);
  });

  it('a linked worktree, whose .git is a file, answers for its own HEAD', () => {
    const main = tempDir('hma-version-main-');
    initRepo(main);
    git(main, 'tag', 'v1.2.3');
    const parent = tempDir('hma-version-linked-');
    const linked = join(parent, 'tree');
    git(main, 'worktree', 'add', '-q', '-b', 'work', linked);
    expect(resolveBuildStamp(linked, '1.2.3')).toBeUndefined();
    const head = commit(linked, 'on the linked tree');
    expect(resolveBuildStamp(linked, '1.2.3')).toBe(`dev.${head.slice(0, 8)}`);
    // The main tree still sits on the tag.
    expect(resolveBuildStamp(main, '1.2.3')).toBeUndefined();
  });

  it('GIT_DIR and GIT_WORK_TREE of another repository do not change the answer', () => {
    const own = tempDir('hma-version-own-');
    const ownHead = initRepo(own);
    const other = tempDir('hma-version-other-');
    initRepo(other);
    const otherHead = commit(other, 'second');
    git(other, 'tag', 'v1.2.3');
    expect(ownHead).not.toBe(otherHead);
    // What a hook of `other` sets for every command it starts.
    vi.stubEnv('GIT_DIR', join(other, '.git'));
    vi.stubEnv('GIT_WORK_TREE', other);
    expect(resolveBuildStamp(own, '1.2.3')).toBe(`dev.${ownHead.slice(0, 8)}`);
  });

  it('a checkout git cannot answer for is stamped dev, never left as the release', () => {
    const dir = tempDir('hma-version-unreadable-');
    mkdirSync(join(dir, '.git'));
    // Not a repository: the real git prints no commit.
    expect(resolveBuildStamp(dir, '1.2.3')).toBe('dev');
    // git missing, or killed by its time limit.
    expect(resolveBuildStamp(dir, '1.2.3', () => null)).toBe('dev');
    expect(resolveBuildStamp(dir, '1.2.3', () => '')).toBe('dev');
    // A repository with no commit yet: git prints the argument back.
    const empty = tempDir('hma-version-empty-');
    git(empty, 'init', '-q');
    expect(resolveBuildStamp(empty, '1.2.3')).toBe('dev');
  });

  it('asks git one question, about the tag of this version only', () => {
    const dir = tempDir('hma-version-args-');
    mkdirSync(join(dir, '.git'));
    const head = 'a'.repeat(40);
    const runner = vi.fn<GitRunner>(() => `${head}\n${head}\n`);
    expect(resolveBuildStamp(dir, '1.2.3-rc.1', runner)).toBeUndefined();
    expect(runner).toHaveBeenCalledTimes(1);
    expect(runner).toHaveBeenCalledWith(join(dir, '.git'), ['rev-parse', 'HEAD', 'refs/tags/v1.2.3-rc.1^{commit}']);
  });

  it('a version that is not a release version is stamped dev and is not put in a git argument', () => {
    const dir = tempDir('hma-version-odd-');
    mkdirSync(join(dir, '.git'));
    const runner = vi.fn<GitRunner>(() => `${'a'.repeat(40)}\n${'a'.repeat(40)}\n`);
    for (const odd of ['', 'next', '1.2', '1.2.3 --upload-pack=x', '1.2.3^{tree}', '1.2.3+local']) {
      expect(resolveBuildStamp(dir, odd, runner)).toBe('dev');
    }
    expect(runner).not.toHaveBeenCalled();
  });
});

describe('generateManifest records the stamp, and only when there is one', () => {
  function fakePackage(prefix: string): string {
    const root = tempDir(prefix);
    mkdirSync(join(root, 'dist'));
    writeFileSync(join(root, 'package.json'), JSON.stringify({ name: 'hackmyagent', version: '1.2.3' }));
    writeFileSync(join(root, 'dist', 'cli.js'), '#!/usr/bin/env node\n');
    return root;
  }

  it('a tree with no .git, and a checkout of the release tag, get the manifest a release has always had', () => {
    const root = fakePackage('hma-version-manifest-release-');
    const plain = generateManifest(root);
    expect(Object.keys(plain).sort()).toEqual(['files', 'version']);

    initRepo(root);
    git(root, 'tag', '-a', 'v1.2.3', '-m', 'Release 1.2.3');
    expect(generateManifest(root)).toEqual(plain);
  });

  it('a checkout of another commit gets a build field, which a signature covers', () => {
    const root = fakePackage('hma-version-manifest-dev-');
    initRepo(root);
    git(root, 'tag', 'v1.2.3');
    const head = commit(root, 'after the release');
    const manifest = generateManifest(root);
    expect(Object.keys(manifest).sort()).toEqual(['build', 'files', 'version']);
    expect(manifest.build).toBe(`dev.${head.slice(0, 8)}`);
    expect(manifest.version).toBe('1.2.3');

    const signed = generateManifest(root, 'k'.repeat(32));
    git(root, 'checkout', '-q', 'v1.2.3');
    const release = generateManifest(root, 'k'.repeat(32));
    expect(release).not.toHaveProperty('build');
    expect(signed.signature).not.toBe(release.signature);
  });
});

describe('the version reported is package.json\'s with the manifest\'s build field appended', () => {
  function distWith(manifest: unknown): string {
    const dist = tempDir('hma-version-dist-');
    if (manifest !== undefined) writeFileSync(join(dist, 'integrity-manifest.json'), typeof manifest === 'string' ? manifest : JSON.stringify(manifest));
    return dist;
  }

  it('no build field: the bare version', () => {
    expect(reportedVersion('1.2.3', distWith({ version: '1.2.3', files: {} }))).toBe('1.2.3');
  });

  it('a build field: appended after a plus sign', () => {
    expect(reportedVersion('1.2.3', distWith({ version: '1.2.3', files: {}, build: 'dev.5a87dd9a' }))).toBe('1.2.3+dev.5a87dd9a');
    expect(reportedVersion('1.2.3', distWith({ version: '1.2.3', files: {}, build: 'dev' }))).toBe('1.2.3+dev');
  });

  it('every stamp a build writes is one the reader appends', () => {
    const dir = tempDir('hma-version-roundtrip-');
    const head = initRepo(dir);
    for (const stamp of [resolveBuildStamp(dir, '1.2.3'), resolveBuildStamp(dir, '1.2.3', () => null)]) {
      expect(stamp).toBeDefined();
      expect(versionOfBuild('1.2.3', stamp)).toBe(`1.2.3+${stamp}`);
    }
    expect(versionOfBuild('1.2.3', resolveBuildStamp(dir, '1.2.3'))).toBe(`1.2.3+dev.${head.slice(0, 8)}`);
  });

  it('no manifest, an unreadable one, or one written for another version: the bare version', () => {
    expect(reportedVersion('1.2.3', distWith(undefined))).toBe('1.2.3');
    expect(reportedVersion('1.2.3', distWith('{ not json'))).toBe('1.2.3');
    expect(reportedVersion('1.2.3', distWith('null'))).toBe('1.2.3');
    expect(reportedVersion('1.2.3', distWith({ version: '1.2.2', files: {}, build: 'dev.5a87dd9a' }))).toBe('1.2.3');
  });

  it('a build field of any other shape is not printed', () => {
    for (const build of ['', 'rc.1', 'dev.', 'dev.XYZ', 'dev.5a87dd9a\n', 'dev.5a87dd9a injected', '\x1b[31mdev', 'DEV', 'dev.5a8', 5, true, null, ['dev'], { dev: 1 }]) {
      expect(versionOfBuild('1.2.3', build), JSON.stringify(build)).toBe('1.2.3');
      expect(reportedVersion('1.2.3', distWith({ version: '1.2.3', files: {}, build })), JSON.stringify(build)).toBe('1.2.3');
    }
  });
});

describe('a build prints one version string in --version, --json and the text footer', { timeout: 300_000 }, () => {
  beforeAll(assertDistFresh);

  // The second step of `npm run build`, as package.json writes it: the one
  // that writes dist/integrity-manifest.json. Run in a copy of the package
  // (package.json, the built dist and the dependencies it resolves), which
  // has no .git until a test makes one.
  const BUILD = (JSON.parse(readFileSync(join(REPO_ROOT, 'package.json'), 'utf8')) as { scripts: { build: string } }).scripts.build;
  const MANIFEST_STEP = BUILD.slice('tsc && '.length);

  let pkg = '';
  let scanned = '';
  let home = '';
  let gitLog = '';
  let standInBin = '';
  beforeAll(() => {
    pkg = tempDir('hma-version-pkg-');
    copyFileSync(join(REPO_ROOT, 'package.json'), join(pkg, 'package.json'));
    cpSync(join(REPO_ROOT, 'dist'), join(pkg, 'dist'), { recursive: true });
    symlinkSync(join(REPO_ROOT, 'node_modules'), join(pkg, 'node_modules'), 'dir');
    scanned = tempDir('hma-version-scanned-');
    writeFileSync(join(scanned, 'SOUL.md'), '# Agent\n\nYou are a helpful assistant.\n');
    home = tempDir('hma-version-home-');
    // A stand-in git, first on PATH for every CLI run below: it records its
    // arguments. The CLI reads the build's record and never asks git for it.
    standInBin = tempDir('hma-version-bin-');
    gitLog = join(standInBin, 'git.log');
    writeFileSync(join(standInBin, 'git'), `#!/bin/sh\necho "$@" >> "${gitLog}"\nexit 1\n`, { mode: 0o755 });
  });

  /** Write the manifest the way the build does, and return it. */
  function buildManifest(): { version: string; build?: string; files: Record<string, string> } {
    const res = spawnSync(MANIFEST_STEP, { shell: true, cwd: pkg, encoding: 'utf8', env: gitFreeEnv(), timeout: 120_000 });
    expect(res.status, res.stderr).toBe(0);
    return JSON.parse(readFileSync(join(pkg, 'dist', 'integrity-manifest.json'), 'utf8'));
  }

  function run(args: string[]): { stdout: string; stderr: string; status: number | null } {
    const res = spawnSync(process.execPath, [join(pkg, 'dist', 'cli.js'), ...args], {
      encoding: 'utf8',
      timeout: 120_000,
      cwd: scanned,
      env: {
        ...process.env,
        NODE_OPTIONS: '',
        NO_COLOR: '1',
        OPENA2A_TELEMETRY: 'off',
        HOME: home,
        XDG_CONFIG_HOME: join(home, '.config'),
        PATH: `${standInBin}${delimiter}${process.env.PATH ?? ''}`,
      },
    });
    return { stdout: (res.stdout ?? '').replace(STRIP_ANSI, ''), stderr: res.stderr ?? '', status: res.status };
  }

  /** What each surface prints. */
  function reported(): { version: string; json: unknown; secureFooter: string; soulFooter: string } {
    const version = run(['--version']);
    expect(version.status, version.stderr).toBe(0);
    const json = JSON.parse(run(['secure', scanned, '--json']).stdout) as { hackmyagentVersion?: unknown };
    const footerOf = (out: string): string => {
      const lines = out.split('\n').filter((l) => l.includes('Scanned with hackmyagent v'));
      expect(lines).toHaveLength(1);
      return lines[0].trim();
    };
    return {
      version: version.stdout.trim(),
      json: json.hackmyagentVersion,
      secureFooter: footerOf(run(['secure', scanned]).stdout),
      soulFooter: footerOf(run(['scan-soul', scanned]).stdout),
    };
  }

  function expectAll(expected: string): void {
    expect(reported()).toEqual({
      version: `hackmyagent ${expected}`,
      json: expected,
      secureFooter: `Scanned with hackmyagent v${expected}`,
      soulFooter: `Scanned with hackmyagent v${expected}`,
    });
    // Whatever else a scan may ask git, it does not ask it for the commit.
    expect(existsSync(gitLog) ? readFileSync(gitLog, 'utf8') : '').not.toContain('rev-parse');
  }

  it('the build script is tsc followed by the manifest step this suite runs', () => {
    expect(BUILD.startsWith('tsc && node -e ')).toBe(true);
    expect(MANIFEST_STEP).toContain('generateManifest(__dirname)');
    expect(existsSync(join(pkg, 'dist', 'cli.js'))).toBe(true);
    expect(existsSync(join(pkg, '.git'))).toBe(false);
  });

  it('built with no .git, as the published package is: the manifest step exits 0 and all print the bare version', () => {
    expect(buildManifest()).not.toHaveProperty('build');
    expectAll(PACKAGE_VERSION);
  });

  it('built on the release tag all print the bare version; built one commit later all print the version with that commit', () => {
    initRepo(pkg);
    git(pkg, 'tag', '-a', `v${PACKAGE_VERSION}`, '-m', `Release ${PACKAGE_VERSION}`);
    expect(buildManifest()).not.toHaveProperty('build');
    expectAll(PACKAGE_VERSION);

    const head = commit(pkg, 'after the release');
    expect(buildManifest().build).toBe(`dev.${head.slice(0, 8)}`);
    expectAll(`${PACKAGE_VERSION}+dev.${head.slice(0, 8)}`);

    // The record is the build's: a later commit with no rebuild changes nothing.
    commit(pkg, 'not built');
    expectAll(`${PACKAGE_VERSION}+dev.${head.slice(0, 8)}`);
  });
});

describe('this checkout', () => {
  beforeAll(assertDistFresh);

  it('the built CLI prints package.json\'s version, with nothing after it but the build its manifest records', () => {
    const dist = join(REPO_ROOT, 'dist');
    const manifest = JSON.parse(readFileSync(join(dist, 'integrity-manifest.json'), 'utf8')) as { version: string; build?: string };
    expect(manifest.version).toBe(PACKAGE_VERSION);
    const expected = manifest.build === undefined ? PACKAGE_VERSION : `${PACKAGE_VERSION}+${manifest.build}`;
    expect(expected).toMatch(/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+dev(\.[0-9a-f]{8})?)?$/);
    expect(reportedVersion(PACKAGE_VERSION, dist)).toBe(expected);

    const res = spawnSync(process.execPath, [join(dist, 'cli.js'), '--version'], {
      encoding: 'utf8',
      timeout: 60_000,
      env: { ...process.env, NODE_OPTIONS: '', NO_COLOR: '1', OPENA2A_TELEMETRY: 'off' },
    });
    expect(res.status, res.stderr).toBe(0);
    expect(res.stdout.replace(STRIP_ANSI, '').trim()).toBe(`hackmyagent ${expected}`);
  });
});
