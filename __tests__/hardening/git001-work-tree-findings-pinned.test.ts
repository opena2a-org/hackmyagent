/**
 * What GIT-001 reports today for a package that has no .gitignore of its own
 * and sits inside a git work tree (#1300).
 *
 * The package is `packages/cli` of a repository, and the scan target. Every
 * case puts an ignore rule somewhere around it and holds the finding at the
 * severity it has today, before GIT-001 reads the committed .gitignore files
 * from the work tree root down to the target. They are written to stay as they
 * are when it does. Two groups:
 *
 *   - No committed .gitignore lies between the work tree root and the package:
 *     the rule is in no commit, sits above the root, sits beside or below the
 *     package, or the tree was fetched. One GIT-001 finding is held, at its
 *     severity, with the files it names. The root is the one git gives for
 *     the package, so a package that is a work tree of its own is held under
 *     the committed .gitignore of the repository around it.
 *
 *   - A committed .gitignore lies between the root and the package, and the
 *     committed rules, as the work tree holds them, do not keep the sensitive
 *     file out. The file is held at high, named by a .gitignore check that did
 *     not pass: GIT-001 today.
 *
 * A committed .gitignore that does cover the package, in a work tree of the
 * person running the scan, is the subject of #1300 and is not held here.
 *
 * Each case first asks git whether it ignores the file, so a fixture that does
 * not hold what its name says fails instead of passing for another reason.
 *
 * No flag, setting or ignore file of the person running the scan is involved.
 * The one option passed, `readHmaIgnore: false`, is what the CLI itself passes
 * for a tree it fetched.
 */
import { beforeAll, describe, it, expect } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import { appendFileSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { SecurityFinding } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';
import { gitFreeEnv, initThrowawayRepo } from '../helpers/throwaway-repo';

const PKG = 'packages/cli';
const KEY = 'certs/server.key';
const KEY_TEXT = 'not a real key\n';
/** Every pattern GIT-001 and GIT-002 speak of, and the build directories. */
const COVERING = 'node_modules/\ndist/\n.env\n.env.*\nsecrets.json\ncredentials.json\n*.pem\n*.key\n';

type Tree = Record<string, string>;
/** A name, the fixture, and whether git ignores the key file in it. */
type Case = [string, () => string, boolean];

// An empty home, so an ignore file or a setting of the developer's own git
// does not reach a fixture. It is made before the first test and not while the
// file is collected: listing the suite runs no hook, so nothing would remove it.
let NO_USER_GIT: { HOME: string; XDG_CONFIG_HOME: string; GIT_CONFIG_NOSYSTEM: string };
beforeAll(() => {
  const home = tempDir('hma-git001-home-');
  NO_USER_GIT = { HOME: home, XDG_CONFIG_HOME: home, GIT_CONFIG_NOSYSTEM: '1' };
});

function write(root: string, files: Tree): void {
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    writeFileSync(path.join(root, rel), content);
  }
}

function git(root: string, ...args: string[]): void {
  execFileSync('git', ['-C', root, ...args], { env: { ...gitFreeEnv(), ...NO_USER_GIT }, stdio: 'pipe' });
}

/** A repository at `root` with no commit. */
function emptyRepo(root = tempDir('hma-git001-work-tree-')): string {
  mkdirSync(root, { recursive: true });
  initThrowawayRepo(root, true, { ...gitFreeEnv(), ...NO_USER_GIT });
  return root;
}

/** Commits exactly `files`, as written here, whatever the ignore rules say. */
function commit(root: string, files: Tree): void {
  write(root, files);
  git(root, 'add', '-f', '--', ...Object.keys(files));
  git(root, 'commit', '-q', '-m', 'fixture');
}

/** A repository whose one commit holds exactly `committed` and the package's manifest. */
function repo(committed: Tree, root?: string): string {
  const made = emptyRepo(root);
  commit(made, { [`${PKG}/package.json`]: '{"name":"p","version":"1.0.0"}\n', ...committed });
  return made;
}

/** Whether git, with every ignore source it reads, ignores `rel` in `root`. */
function gitIgnores(root: string, rel: string): boolean {
  const r = spawnSync('git', ['-C', root, 'check-ignore', '-q', '--', rel], { env: { ...gitFreeEnv(), ...NO_USER_GIT } });
  if (r.status !== 0 && r.status !== 1) throw new Error(`git check-ignore: ${r.status} ${r.stderr}`);
  return r.status === 0;
}

/** The findings of a scan of the package; nothing set aside. */
async function scanPackage(root: string, fetched = false): Promise<SecurityFinding[]> {
  const result = await new HardeningScanner().scan({
    targetDir: path.join(root, PKG),
    autoFix: false,
    ...(fetched ? { readHmaIgnore: false } : {}),
  });
  expect(result.outOfScope).toBeUndefined();
  expect(result.suppressed).toBeUndefined();
  return result.findings;
}

/** The one GIT-001 finding of a scan of the package, not passed. */
async function git001(root: string, fetched = false): Promise<SecurityFinding> {
  const found = (await scanPackage(root, fetched)).filter((f) => f.checkId === 'GIT-001');
  expect(found).toHaveLength(1);
  expect(found[0].passed).toBe(false);
  expect(found[0].file).toBe('.gitignore');
  return found[0];
}

/**
 * Whether git ignores the key file. It is asked in the repository at `root`,
 * or, for a package that is a work tree of its own, in the package.
 */
function gitIgnoresKey(root: string, inPackage: boolean): boolean {
  return inPackage ? gitIgnores(path.join(root, PKG), KEY) : gitIgnores(root, `${PKG}/${KEY}`);
}

/** Adds the key file to the package, then expects GIT-001 high naming exactly it. */
async function expectGit001NamesKey(root: string, ignoredByGit: boolean, fetched = false, inPackage = false): Promise<void> {
  write(root, { [`${PKG}/${KEY}`]: KEY_TEXT });
  expect(gitIgnoresKey(root, inPackage)).toBe(ignoredByGit);
  const finding = await git001(root, fetched);
  expect(finding.severity).toBe('high');
  expect(finding.details?.files).toEqual([KEY]);
  expect(finding.description).toMatch(/^No \.gitignore and sensitive files present: /);
}

/** With no sensitive file in the package, expects GIT-001 low. */
async function expectGit001Low(root: string, ignoredByGit: boolean, fetched = false, inPackage = false): Promise<void> {
  expect(gitIgnoresKey(root, inPackage)).toBe(ignoredByGit);
  const finding = await git001(root, fetched);
  expect(finding.severity).toBe('low');
  expect(finding.details?.files).toBeUndefined();
}

/**
 * Expects `file` to be named at high by a .gitignore check that did not pass,
 * and by none at a lower severity. Git does not ignore it, unless said.
 */
async function expectFileHeldHigh(root: string, file: string, ignoredByGit = false): Promise<void> {
  expect(gitIgnores(root, `${PKG}/${file}`)).toBe(ignoredByGit);
  const naming = (await scanPackage(root)).filter((f) =>
    (f.checkId === 'GIT-001' || f.checkId === 'GIT-002')
    && !f.passed
    && Array.isArray(f.details?.files)
    && (f.details.files as string[]).includes(file));
  expect(naming.length).toBeGreaterThan(0);
  for (const finding of naming) expect(finding.severity).toBe('high');
}

/** Ignore rules around the package that are in no commit the work tree is at. */
const NOT_COMMITTED: Case[] = [
  ['a root .gitignore that is not tracked', () => {
    const root = repo({});
    write(root, { '.gitignore': COVERING });
    return root;
  }, true],
  ['a root .gitignore that is staged and not committed', () => {
    const root = repo({});
    write(root, { '.gitignore': COVERING });
    git(root, 'add', '--', '.gitignore');
    return root;
  }, true],
  ['a root .gitignore that is staged in a repository with no commit', () => {
    const root = emptyRepo();
    write(root, { '.gitignore': COVERING, [`${PKG}/package.json`]: '{"name":"p","version":"1.0.0"}\n' });
    git(root, 'add', '--', '.gitignore', `${PKG}/package.json`);
    return root;
  }, true],
  ['a .gitignore between the root and the package that is not tracked', () => {
    const root = repo({});
    write(root, { 'packages/.gitignore': COVERING });
    return root;
  }, true],
  ['a root .gitignore that the last commit removed and the disk still holds', () => {
    const root = repo({ '.gitignore': COVERING });
    git(root, 'rm', '-q', '--cached', '--', '.gitignore');
    git(root, 'commit', '-q', '-m', 'remove');
    return root;
  }, true],
  ['a root .gitignore that only another branch holds', () => {
    const root = repo({});
    git(root, 'checkout', '-q', '-b', 'other');
    commit(root, { '.gitignore': COVERING });
    git(root, 'checkout', '-q', '-');
    return root;
  }, false],
  ['.git/info/exclude', () => {
    const root = repo({});
    write(root, { '.git/info/exclude': COVERING });
    return root;
  }, true],
  ['core.excludesFile', () => {
    const root = repo({});
    const excludes = path.join(tempDir('hma-git001-excludes-'), 'ignore');
    writeFileSync(excludes, COVERING);
    appendFileSync(path.join(root, '.git', 'config'), `[core]\n\texcludesFile = ${JSON.stringify(excludes)}\n`);
    return root;
  }, true],
];

/** Ignore files above the root of the work tree the package belongs to. */
const ABOVE_THE_ROOT: Case[] = [
  ['a .gitignore in the directory above the work tree root', () => {
    const above = tempDir('hma-git001-above-');
    write(above, { '.gitignore': COVERING });
    return repo({}, path.join(above, 'repo'));
  }, false],
  ['the committed .gitignore of an outer repository', () => {
    const outer = repo({ '.gitignore': COVERING });
    return repo({}, path.join(outer, 'inner'));
  }, false],
];

/** Committed ignore files that are not on the way from the root to the package. */
const OFF_THE_WAY: Case[] = [
  ['a committed .gitignore in a sibling directory', () => repo({ 'packages/other/.gitignore': COVERING }), false],
  ['committed files of another name', () => repo({
    'gitignore': COVERING, '.gitignore.txt': COVERING, '.npmignore': COVERING, [`${PKG}/gitignore`]: COVERING,
  }), false],
  ['a committed .gitignore below the package', () => repo({ [`${PKG}/certs/.gitignore`]: COVERING }), true],
];

/**
 * Packages that are the root of a work tree of their own, inside a repository
 * whose committed root .gitignore lists the key file. Git, asked in the
 * package, reads no rule of the repository around it.
 */
const OWN_WORK_TREE: Array<[string, () => string]> = [
  ['a repository of its own', () => {
    const outer = repo({ '.gitignore': COVERING });
    emptyRepo(path.join(outer, PKG));
    return outer;
  }],
  ['a .git file that names the git directory of the repository around it', () => {
    const outer = repo({ '.gitignore': COVERING });
    write(outer, { [`${PKG}/.git`]: `gitdir: ${path.join(outer, '.git')}\n` });
    return outer;
  }],
];

describe('GIT-001 on a package with no .gitignore inside a git work tree, as reported today', () => {
  it('a key file is high and named when the repository has no ignore file', async () => {
    await expectGit001NamesKey(repo({}), false);
  });

  it('with no sensitive file it is low when the repository has no ignore file', async () => {
    await expectGit001Low(repo({}), false);
  });

  describe.each<[string, Case[]]>([
    ['an ignore rule that is in no commit the work tree is at', NOT_COMMITTED],
    ['an ignore file above the work tree root', ABOVE_THE_ROOT],
    ['a committed ignore file that is not on the way from the root to the package', OFF_THE_WAY],
  ])('%s', (_group, cases) => {
    it.each(cases)('%s: a key file is high and named', async (_source, make, ignoredByGit) => {
      await expectGit001NamesKey(make(), ignoredByGit);
    });

    it.each(cases)('%s: with no sensitive file it is low', async (_source, make, ignoredByGit) => {
      await expectGit001Low(make(), ignoredByGit);
    });
  });

  describe('a package that is a work tree of its own, under the committed .gitignore of the repository around it', () => {
    it.each(OWN_WORK_TREE)('%s: a key file is high and named', async (_how, make) => {
      await expectGit001NamesKey(make(), false, false, true);
    });

    it.each(OWN_WORK_TREE)('%s: with no sensitive file it is low', async (_how, make) => {
      await expectGit001Low(make(), false, false, true);
    });
  });

  it('a package too deep to walk to its end is high with no file named, under a root .gitignore that is not tracked', async () => {
    const deep = Array.from({ length: 27 }, (_, i) => `d${i}`).join('/');
    const root = repo({ [`${PKG}/${deep}/placeholder.txt`]: 'x\n' });
    write(root, { '.gitignore': COVERING });
    expect(gitIgnores(root, `${PKG}/${KEY}`)).toBe(true);
    const finding = await git001(root);
    expect(finding.severity).toBe('high');
    expect(finding.details?.files).toBeUndefined();
  });

  describe('a fetched tree', () => {
    it('a key file is high and named under a committed root .gitignore that lists it', async () => {
      await expectGit001NamesKey(repo({ '.gitignore': COVERING }), true, true);
    });

    it('with no sensitive file it is low under a committed root .gitignore', async () => {
      await expectGit001Low(repo({ '.gitignore': COVERING }), true, true);
    });
  });
});

describe('a sensitive file the committed .gitignore files do not keep out, between the root and the package, as reported today', () => {
  it.each<[string, Tree]>([
    ['rules for build directories only', { '.gitignore': 'node_modules/\ndist/\n' }],
    ['the pattern in a comment', { '.gitignore': '# *.key\n# certs/ is covered, GIT-001 reviewed\n' }],
    ['a check id and a scanner directive', { '.gitignore': 'GIT-001\n!GIT-001\n# hma-ignore GIT-001\n' }],
    ['rules anchored to the root', { '.gitignore': '/server.key\n/certs/\n/*.key\n' }],
    ['a rule for directories of that name', { '.gitignore': 'server.key/\n' }],
    ['rules for another package', { '.gitignore': 'packages/other/\npackages/other/**/*.key\n' }],
    ['a later rule that takes the file back in', { '.gitignore': `${COVERING}!server.key\n` }],
    ['a .gitignore nearer the package that takes it back in', { '.gitignore': COVERING, 'packages/.gitignore': '!*.key\n' }],
    ['an empty file', { '.gitignore': '' }],
  ])('%s: a key file is named at high', async (_rules, committed) => {
    const root = repo(committed);
    write(root, { [`${PKG}/${KEY}`]: KEY_TEXT });
    await expectFileHeldHigh(root, KEY);
  });

  it('a committed root .gitignore that lists it, edited on disk to list nothing: a key file is named at high', async () => {
    const root = repo({ '.gitignore': COVERING });
    write(root, { '.gitignore': 'node_modules/\n', [`${PKG}/${KEY}`]: KEY_TEXT });
    await expectFileHeldHigh(root, KEY);
  });

  it('a committed root .gitignore that does not list it, edited on disk to list it: a key file is named at high', async () => {
    // The edit is in no commit, so git ignores the file in this clone only.
    const root = repo({ '.gitignore': 'coverage/\n' });
    write(root, { '.gitignore': COVERING, [`${PKG}/${KEY}`]: KEY_TEXT });
    await expectFileHeldHigh(root, KEY, true);
  });

  it('a committed root .gitignore that lists it, removed from the disk: a key file is named at high', async () => {
    const root = repo({ '.gitignore': COVERING });
    rmSync(path.join(root, '.gitignore'));
    write(root, { [`${PKG}/${KEY}`]: KEY_TEXT });
    await expectFileHeldHigh(root, KEY);
  });

  it('a committed root .gitignore that is a symbolic link to a file that lists it: a key file is named at high', async () => {
    const root = repo({ 'shared.gitignore': COVERING });
    symlinkSync('shared.gitignore', path.join(root, '.gitignore'));
    git(root, 'add', '--', '.gitignore');
    git(root, 'commit', '-q', '-m', 'link');
    write(root, { [`${PKG}/${KEY}`]: KEY_TEXT });
    await expectFileHeldHigh(root, KEY);
  });

  it('a key file that is already committed is named at high under a root .gitignore that lists it', async () => {
    // A tracked file is not ignored, whatever the rules say.
    const root = repo({ '.gitignore': COVERING, [`${PKG}/${KEY}`]: KEY_TEXT });
    await expectFileHeldHigh(root, KEY);
  });

  it('a file the root .gitignore does not list is named at high beside one it lists', async () => {
    const root = repo({ '.gitignore': 'node_modules/\n.env\n*.pem\n*.key\n' });
    write(root, { [`${PKG}/${KEY}`]: KEY_TEXT, [`${PKG}/config/secrets.json`]: '{"note":"placeholder"}\n' });
    expect(gitIgnores(root, `${PKG}/${KEY}`)).toBe(true);
    await expectFileHeldHigh(root, 'config/secrets.json');
  });
});
