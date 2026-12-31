/**
 * #943 — what DEP-001 reports today for a package.json with no lock file
 * beside it, across the ways a manifest can write its dependency fields.
 *
 * Each case is a default scan of a tree that holds the manifest and no lock
 * file: no flag, no setting, no ignore file. Each is reported once, at medium
 * severity, with `file` naming the lock file the fix creates. The cases
 * differ in one thing at a time (which field carries the dependency, how the
 * field is written, how the file is encoded), so a change to how the check
 * reads the manifest shows here as the exact cases whose result it moves.
 *
 * The first half runs the scanner in process; the second runs the built CLI
 * the way the issue does, `secure <dir> --ci`, and reads the same finding from
 * its text and its JSON.
 */

import { describe, it, expect, beforeAll, beforeEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { HardeningScanner } from '../../src/hardening/scanner';
import type { SecurityFinding } from '../../src/hardening/security-check';
import { tempDir } from '../helpers/temp-dir';
import { assertDistFresh } from '../helpers/dist-freshness';

const SCAN_TIMEOUT = 120_000;

/** The manifest the issue reproduces with, byte for byte. */
const ISSUE_MANIFEST = '{"name":"x","version":"1.0.0"}';

/** A manifest with `fields` (raw JSON members) after the name and version. */
function manifest(...fields: string[]): string {
  return `{\n  ${['"name": "x"', '"version": "1.0.0"', ...fields].join(',\n  ')}\n}\n`;
}

const PINNED = '{ "left-pad": "1.3.0" }';

type Tree = Record<string, string>;

/** A dependency declared under exactly one field of the manifest. */
const ONE_FIELD: Array<[string, Tree]> = [
  ['dependencies', { 'package.json': manifest(`"dependencies": ${PINNED}`) }],
  ['devDependencies', { 'package.json': manifest(`"devDependencies": ${PINNED}`) }],
  ['peerDependencies', { 'package.json': manifest(`"peerDependencies": ${PINNED}`) }],
  ['optionalDependencies', { 'package.json': manifest(`"optionalDependencies": ${PINNED}`) }],
  ['bundleDependencies', { 'package.json': manifest('"bundleDependencies": ["left-pad"]') }],
  ['bundledDependencies', { 'package.json': manifest('"bundledDependencies": ["left-pad"]') }],
  [
    'workspaces, with the dependency in a workspace package',
    {
      'package.json': manifest('"workspaces": ["packages/*"]'),
      'packages/a/package.json': `{\n  "name": "a",\n  "version": "1.0.0",\n  "dependencies": ${PINNED}\n}\n`,
    },
  ],
];

/** The same dependency, with the field or the file written another way. */
const OTHER_SPELLINGS: Array<[string, Tree]> = [
  [
    'has three empty dependency fields ahead of the one that names a package',
    {
      'package.json': manifest(
        '"dependencies": {}',
        '"peerDependencies": {}',
        '"optionalDependencies": {}',
        `"devDependencies": ${PINNED}`,
      ),
    },
  ],
  [
    'writes dependencies twice, empty and then with a package',
    { 'package.json': manifest('"dependencies": {}', `"dependencies": ${PINNED}`) },
  ],
  [
    'writes dependencies as a list of names',
    { 'package.json': manifest('"dependencies": ["left-pad@1.3.0"]') },
  ],
  [
    'starts with a byte order mark',
    { 'package.json': `\uFEFF${manifest(`"dependencies": ${PINNED}`)}` },
  ],
  [
    'uses Windows line endings',
    { 'package.json': manifest(`"dependencies": ${PINNED}`).replace(/\n/g, '\r\n') },
  ],
  [
    'ends its last member with a comma',
    { 'package.json': `{\n  "name": "x",\n  "version": "1.0.0",\n  "dependencies": ${PINNED},\n}\n` },
  ],
];

/** Manifests that name no package under any dependency field. */
const NO_PACKAGE_NAMED: Array<[string, Tree]> = [
  ['is the one the issue gives, a name and a version', { 'package.json': ISSUE_MANIFEST }],
  ['is an empty object', { 'package.json': '{}\n' }],
  [
    'has all four dependency fields, each empty',
    {
      'package.json': manifest(
        '"dependencies": {}',
        '"devDependencies": {}',
        '"peerDependencies": {}',
        '"optionalDependencies": {}',
      ),
    },
  ],
  ['is a file with no bytes', { 'package.json': '' }],
];

const ALL_CASES: Array<[string, Tree]> = [
  ...ONE_FIELD.map(([label, tree]): [string, Tree] => [`declares a dependency under ${label}`, tree]),
  ...OTHER_SPELLINGS,
  ...NO_PACKAGE_NAMED,
];

function writeTree(dir: string, tree: Tree): void {
  for (const [rel, content] of Object.entries(tree)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
}

/** What a reader of the report is told about one DEP-001 finding. */
interface Reported {
  passed: boolean | undefined;
  severity: string | undefined;
  file: string | undefined;
  message: string | undefined;
}

function reported(findings: SecurityFinding[] | undefined): Reported[] {
  return (findings ?? [])
    .filter((f) => f.checkId === 'DEP-001')
    .map((f) => ({ passed: f.passed, severity: f.severity, file: f.file, message: f.message }));
}

/** The one finding every case below is reported as. */
const MISSING_LOCK_FILE: Reported = {
  passed: false,
  severity: 'medium',
  file: 'package-lock.json',
  message: 'No lock file found - dependency versions may vary between installs',
};

describe('#943 DEP-001 on a package.json with no lock file (scanner)', () => {
  let dir: string;

  beforeEach(() => {
    dir = tempDir('hma-943-dep001-');
  });

  async function scan(tree: Tree): Promise<{ shown: Reported[]; all: Reported[] }> {
    writeTree(dir, tree);
    const result = await new HardeningScanner().scan({ targetDir: dir });
    return { shown: reported(result.findings), all: reported(result.allFindings) };
  }

  it.each(ONE_FIELD)(
    'reports the missing lock file at medium when the only dependency is under %s',
    async (_label, tree) => {
      expect(await scan(tree)).toEqual({ shown: [MISSING_LOCK_FILE], all: [MISSING_LOCK_FILE] });
    },
    SCAN_TIMEOUT,
  );

  it.each(OTHER_SPELLINGS)(
    'reports the missing lock file at medium when the manifest %s',
    async (_label, tree) => {
      expect(await scan(tree)).toEqual({ shown: [MISSING_LOCK_FILE], all: [MISSING_LOCK_FILE] });
    },
    SCAN_TIMEOUT,
  );

  it.each(NO_PACKAGE_NAMED)(
    'reports the missing lock file at medium when the manifest %s',
    async (_label, tree) => {
      expect(await scan(tree)).toEqual({ shown: [MISSING_LOCK_FILE], all: [MISSING_LOCK_FILE] });
    },
    SCAN_TIMEOUT,
  );
});

describe('#943 DEP-001 on a package.json with no lock file (secure --ci)', () => {
  // A checkout that has not built fails here, naming the command to run.
  beforeAll(assertDistFresh);

  const CLI = path.join(__dirname, '..', '..', 'dist', 'cli.js');

  /** `secure <dir> --ci` plus `extra`, under a HOME of its own. */
  function secure(tree: Tree, ...extra: string[]): string {
    const dir = tempDir('hma-943-dep001-cli-');
    const home = tempDir('hma-943-dep001-home-');
    writeTree(dir, tree);
    const run = spawnSync(process.execPath, [CLI, 'secure', dir, '--ci', ...extra], {
      encoding: 'utf8',
      env: { ...process.env, HOME: home },
    });
    expect(run.error, `the CLI did not start: ${run.error?.message}`).toBeUndefined();
    return run.stdout ?? '';
  }

  it.each(ALL_CASES)(
    'lists the finding at medium in --json when the manifest %s',
    (_label, tree) => {
      const report = JSON.parse(secure(tree, '--json')) as {
        findings: SecurityFinding[];
        allFindings: SecurityFinding[];
      };
      expect(reported(report.findings)).toEqual([MISSING_LOCK_FILE]);
      expect(reported(report.allFindings)).toEqual([MISSING_LOCK_FILE]);
    },
    SCAN_TIMEOUT,
  );

  it(
    'prints the finding as MEDIUM under package-lock.json for the manifest the issue gives',
    () => {
      const lines = secure({ 'package.json': ISSUE_MANIFEST }).split('\n');
      const title = lines.findIndex((line) => /MEDIUM\s+Dependency Lock File/.test(line));
      expect(title, 'no line reads "MEDIUM  Dependency Lock File"').toBeGreaterThanOrEqual(0);
      const check = lines.findIndex((line, i) => i > title && /Check: /.test(line));
      const block = lines.slice(title, check + 1).join('\n');
      expect(block).toContain('package-lock.json');
      expect(block).toContain('Check: DEP-001');
    },
    SCAN_TIMEOUT,
  );
});
