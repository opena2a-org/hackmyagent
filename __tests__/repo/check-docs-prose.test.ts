/**
 * scripts/check-docs-prose.mjs: the prose rules for the Markdown a reader
 * outside the tool sees. No dash written as a spaced double hyphen, an em dash
 * or a spaced en dash, and no section named "Why this exists/matters".
 *
 * The cases are strings in this file rather than fixture files: a Markdown
 * fixture would itself be a tracked document, and every `.md` under
 * `__tests__/` is out of the check's scope by design.
 */
import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { checkFiles, checkText, inScope, trackedFiles } from '../../scripts/check-docs-prose.mjs';
import { tempDir } from '../helpers/temp-dir';
import { gitFreeEnv, initThrowawayRepo } from '../helpers/throwaway-repo';
import { timeScaling, scalesLinearly, describeScaling } from '../helpers/scaling-time';

const REPO_ROOT = path.resolve(__dirname, '..', '..');
const SCRIPT = path.join(REPO_ROOT, 'scripts', 'check-docs-prose.mjs');

const EM = '—';
const EN = '–';

const linesOf = (text: string): number[] => checkText(text).map((h: { line: number }) => h.line);

describe('check-docs-prose: dashes in prose', () => {
  it('reports each dash form on its own line', () => {
    const doc = [
      '# Title',
      '',
      'A sentence -- with a spaced double hyphen.',
      `A sentence ${EM} with an em dash.`,
      `A sentence${EM}with an unspaced em dash.`,
      `A sentence ${EN} with a spaced en dash.`,
      'A line that ends with a dash --',
      'and carries on here.',
    ].join('\n');
    expect(linesOf(doc)).toEqual([3, 4, 5, 6, 7]);
  });

  it('reports a dash in a heading, a list item and a table cell', () => {
    const doc = [`## Surface ${EM} repo`, '', `- **Item** -- text`, '', `| A | ${EM} |`].join('\n');
    expect(linesOf(doc)).toEqual([1, 3, 5]);
  });

  it('leaves code, comments, front matter and markup alone', () => {
    const doc = [
      '---',
      `title: front matter ${EM} not prose`,
      '---',
      '',
      '```bash',
      'printf -- "%s" x  # comment -- inside a fence',
      `echo "${EM}"`,
      '```',
      '',
      '~~~',
      'a -- b',
      '~~~',
      '',
      '1. A list item with an indented fence:',
      '   ```',
      '   cmd -- arg',
      '   ```',
      '',
      'Run `cmd -- path` and `a ' + EM + ' b` inline.',
      'Output reads `(score clamped from 100',
      `  to 74 -- 1 HIGH ${EM} unaddressed)` + '`.',
      '',
      '<!-- a comment -- on one line -->',
      '<!--',
      `a comment ${EM} over lines`,
      '-->',
      '',
      'Pass `--flag` or --flag=value to an end-to-end run over pages 1' + EN + '3.',
      '',
      '| Col | Col |',
      '| -- | :--: |',
      '',
      'Text',
      '--',
    ].join('\n');
    expect(checkText(doc)).toEqual([]);
  });

  it('does not let a masked code span turn into a spaced double hyphen', () => {
    expect(checkText('Join `a`--`b` here.')).toEqual([]);
    expect(linesOf('Join `a` -- `b` here.')).toEqual([1]);
  });

  it('still checks prose after a comment closes and after an unclosed backtick', () => {
    expect(linesOf(`<!-- note --> then ${EM} prose`)).toEqual([1]);
    expect(linesOf('An odd ` backtick -- here.')).toEqual([1]);
  });

  // #999 — a four-space indented code block was read as prose.
  it('leaves an indented code block alone, and reads the prose around it', () => {
    const doc = [
      'Run this:',
      '',
      '    cmd -- arg',
      `    echo "${EM}"`,
      '',
      '    more -- code after a blank line in the block',
      'Back to prose -- here.',
      '',
      '# Heading',
      '    code -- right after a heading',
      '',
      '\tcode -- indented with a tab',
      '',
      'A paragraph',
      '    continued -- four columns in, still the paragraph.',
    ].join('\n');
    expect(linesOf(doc)).toEqual([7, 15]);
  });

  it('reads a list item\'s indented paragraph as prose and its deeper indent as code', () => {
    const doc = [
      '- Item',
      '',
      '    A paragraph of the item -- four columns in.',
      '',
      '      code in the item -- six columns in',
      '',
      '1. Numbered',
      '',
      '   Its paragraph -- three columns in.',
      '',
      '       code -- seven columns in',
      '',
      'After the list',
      '',
      '    code -- the list is closed',
    ].join('\n');
    expect(linesOf(doc)).toEqual([3, 9]);
  });

  // #999 — the delimiter-row expression backtracked quadratically: 2.8 s at
  // 80,000 spaces after a hyphen, 45.6 s at 320,000.
  it('reads a hyphen followed by a long run of spaces in linear time', () => {
    // 4,096 spaces against 65,536.
    const time = timeScaling(() => checkText, (bytes) => `-${' '.repeat(bytes / 16)}x`);
    expect(scalesLinearly(time), describeScaling(time)).toBe(true);
    // The delimiter rows it recognised are still markup.
    expect(checkText(['| a | b |', '|-|:-:|', '-|', '| --- |'].join('\n'))).toEqual([]);
  });
});

describe('check-docs-prose: "Why this exists" sections', () => {
  it('reports the heading and bold-label forms, with or without a noun between', () => {
    const doc = [
      '## Why this exists',
      '### Why this matters',
      '## Why this playbook exists',
      '**Why this exists.** Some text.',
      '<h2>Why this matters</h2>',
    ].join('\n');
    expect(linesOf(doc)).toEqual([1, 2, 3, 4, 5]);
  });

  it('does not report other headings, prose mentions or code', () => {
    const doc = [
      '## Why the scan exits 2',
      '',
      'This playbook exists because per-finding review finds bugs.',
      '',
      '```md',
      '## Why this exists',
      '```',
    ].join('\n');
    expect(checkText(doc)).toEqual([]);
  });
});

describe('check-docs-prose: scope', () => {
  it.each([
    'README.md',
    'CONTRIBUTING.md',
    'docs/release-playbook.md',
    'docs/use-cases/ci-pipeline.md',
    'src/nanomind-core/README.md',
    'changelog.d/README.md',
    '.github/PULL_REQUEST_TEMPLATE.md',
    'docs/page.mdx',
    // Under changelog/, only a release's own files are left out: see the block below.
    'changelog/README.md',
    'changelog/1.2.3/README.md',
    'changelog/1.2.3/notes.md',
    'changelog/1.2.3/01-added.mdx',
    'changelog/1.2.3/drafts/01-added.md',
    'changelog/next/01-added.md',
    'changelog/01-added.md',
    'docs/1.2.3/01-added.md',
    'docs/changelog.md',
  ])('checks %s', (p) => {
    expect(inScope(p)).toBe(true);
  });

  it.each([
    'CHANGELOG.md',
    'changelog.d/946-check-and-attack.md',
    'LICENSE.md',
    '__tests__/fixtures/skill-permissions/hyperstack/SKILL.md',
    'test/SOUL.md',
    'test/fixtures/capability-manifests/README.md',
    'test-fixtures/README.md',
    'test-server/README.md',
    'node_modules/pkg/README.md',
    'dist/README.md',
    'golden/hma/expected.md',
    'docs/examples/input.md',
    'docs/corpus/sample.md',
    'docs/__snapshots__/out.md',
    'notes.txt',
  ])('skips %s', (p) => {
    expect(inScope(p)).toBe(false);
  });
});

/**
 * A release moves each pending entry, as it was written, into
 * changelog/<version>/NN-<type>.md. The fragments are out of scope, so the
 * files that take their text are too: a release commit must pass this check
 * with the entries unchanged.
 */
describe("check-docs-prose: a release's files under changelog/<version>/", () => {
  const CHANGELOG_SCRIPT = path.join(REPO_ROOT, 'scripts', 'changelog.mjs');

  it.each([
    'changelog/1.2.3/01-added.md',
    'changelog/1.2.3/02-fixed.md',
    'changelog/1.2.3/07-known-issue.md',
    'changelog/0.34.0/12-fixed.md',
    'changelog/1.0.0-rc.1/03-security.md',
    'packages/core/changelog/1.2.3/01-added.md',
  ])('skips %s', (p) => {
    expect(inScope(p)).toBe(false);
  });

  it('a release of entries that hold dashes passes on the tracked files, and the files are named as the scope expects', () => {
    const dir = tempDir('hma-docs-prose-release-');
    initThrowawayRepo(dir);
    const write = (rel: string, text: string): void => {
      fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      fs.writeFileSync(path.join(dir, rel), text);
    };
    const git = (...args: string[]): void => {
      const r = spawnSync('git', ['-C', dir, ...args], { env: gitFreeEnv(), encoding: 'utf8' });
      expect(r.status, r.stderr).toBe(0);
    };
    const pointer = 'Entries for the next release are files in `changelog.d/`.';
    write('CHANGELOG.md', ['# Changelog', '', '## [Unreleased]', '', pointer, '', '## [0.5.0] - 2026-01-10', '', '### Fixed', '', '- an old fix (#1)', ''].join('\n'));
    write('changelog.d/README.md', 'Add an entry with the `new` command.\n');
    write('package.json', JSON.stringify({ name: 'fx', version: '0.6.0' }, null, 2) + '\n');
    write('docs/page.md', '# Page\n\nA page with no dash.\n');
    // One entry of each type, each with a dash the rules report. A removed entry needs the minor number to rise: 0.5.0 to 0.6.0.
    const entries: Array<[string, string, string]> = [
      ['added', 'a-111111.md', `- a new thing ${EM} with an em dash`],
      ['changed', 'b-222222.md', '- a changed thing -- with a spaced double hyphen'],
      ['deprecated', 'c-333333.md', `- a deprecated thing ${EN} with a spaced en dash`],
      ['removed', 'g-777777.md', `- a removed thing ${EM} here`],
      ['fixed', 'd-444444.md', `#### A fix ${EM} titled\n\nA paragraph${EM}with an unspaced em dash.`],
      ['security', 'e-555555.md', `- a tightened thing ${EM} here`],
      ['known-issue', 'f-666666.md', `- a known issue ${EM} here`],
    ];
    for (const [type, name, body] of entries) write(`changelog.d/${name}`, ['---', `type: ${type}`, '---', body, ''].join('\n'));

    const release = spawnSync(process.execPath, [CHANGELOG_SCRIPT, 'release', '--version', '0.6.0', '--date', '2026-02-01'], {
      cwd: dir,
      env: gitFreeEnv(),
      encoding: 'utf8',
    });
    expect(release.status, release.stderr).toBe(0);
    git('add', '-A');

    const partNames = fs.readdirSync(path.join(dir, 'changelog', '0.6.0')).sort();
    expect(partNames).toEqual(['01-added.md', '02-changed.md', '03-deprecated.md', '04-removed.md', '05-fixed.md', '06-security.md', '07-known-issue.md']);
    const parts = partNames.map((name) => `changelog/0.6.0/${name}`);
    for (const [, , body] of entries) {
      // The entry is in a part file as it was written, dash and all.
      expect(parts.some((rel) => fs.readFileSync(path.join(dir, rel), 'utf8').includes(`${body}\n`)), body).toBe(true);
    }
    for (const rel of parts) {
      // Not vacuous: read as a page, each of these files breaks the rules.
      expect(checkFiles([rel], dir).length, rel).toBeGreaterThan(0);
      expect(inScope(rel), rel).toBe(false);
    }

    // The tracked files in scope are the pages, and none of them is a part file or the index.
    const tracked = trackedFiles(dir);
    expect(tracked).toEqual(['changelog.d/README.md', 'docs/page.md']);
    expect(checkFiles(tracked, dir)).toEqual([]);

    // A page added beside the part files is still read.
    write('changelog/0.6.0/notes.md', `A note ${EM} with a dash.\n`);
    write('changelog/README.md', `About this folder ${EM} with a dash.\n`);
    git('add', '-A');
    expect(checkFiles(trackedFiles(dir), dir)).toEqual([
      'changelog/0.6.0/notes.md:1: em dash (U+2014) in prose',
      'changelog/README.md:1: em dash (U+2014) in prose',
    ]);
  });

  it("this repository: every file a release of the pending entries writes is out of scope", () => {
    const fragments = fs.readdirSync(path.join(REPO_ROOT, 'changelog.d')).filter((n) => n !== 'README.md');
    if (fragments.length === 0) {
      // Nothing is pending right after a release: the released files are then the ones the check must leave out.
      const root = path.join(REPO_ROOT, 'changelog');
      const versions = fs.existsSync(root) ? fs.readdirSync(root).filter((v) => fs.statSync(path.join(root, v)).isDirectory()) : [];
      for (const v of versions) {
        for (const name of fs.readdirSync(path.join(root, v))) {
          if (/^\d{2,}-/.test(name)) expect(inScope(`changelog/${v}/${name}`), `changelog/${v}/${name}`).toBe(false);
        }
      }
      return;
    }
    // A scratch copy is released, never the repository itself.
    const dir = tempDir('hma-docs-prose-pending-');
    const source = fs.readFileSync(path.join(REPO_ROOT, 'CHANGELOG.md'), 'utf8');
    fs.writeFileSync(path.join(dir, 'CHANGELOG.md'), source);
    fs.cpSync(path.join(REPO_ROOT, 'changelog.d'), path.join(dir, 'changelog.d'), { recursive: true });
    const newest = /^## \[(\d+)\.(\d+)\.(\d+)\] - /m.exec(source);
    expect(newest, 'CHANGELOG.md has no dated release heading').not.toBeNull();
    // The next version a release with a breaking entry may carry: the minor rises below 1.0.0, the major from it on.
    const version = Number(newest![1]) === 0 ? `0.${Number(newest![2]) + 1}.0` : `${Number(newest![1]) + 1}.0.0`;
    const release = spawnSync(process.execPath, [CHANGELOG_SCRIPT, 'release', '--version', version, '--date', '2026-01-01'], {
      cwd: dir,
      env: gitFreeEnv(),
      encoding: 'utf8',
      maxBuffer: 1 << 26,
    });
    expect(release.status, release.stderr).toBe(0);

    const parts = fs.readdirSync(path.join(dir, 'changelog', version)).sort().map((name) => `changelog/${version}/${name}`);
    expect(parts.length).toBeGreaterThan(0);
    for (const rel of parts) expect(inScope(rel), rel).toBe(false);
    const hits = checkFiles(parts, dir);
    console.log(`docs prose scope: ${fragments.length} pending entries -> ${parts.length} part files for ${version}, all out of scope; read as pages they would carry ${hits.length} hit(s)`);
  });
});

describe('check-docs-prose: command line', () => {
  it("passes on this repository's tracked docs", () => {
    const run = spawnSync(process.execPath, [SCRIPT], { cwd: REPO_ROOT, encoding: 'utf8' });
    expect(run.status, `${run.stdout}\n${run.stderr}`).toBe(0);
    // Non-vacuity: a file list that came back empty would also exit 0.
    const count = Number(/(\d+) file\(s\)/.exec(run.stdout)?.[1] ?? 0);
    expect(count).toBeGreaterThan(10);
  });

  it('exits 1 and names file:line for each hit in a named file', () => {
    const dir = tempDir('hma-docs-prose-');
    const file = path.join(dir, 'page.md');
    fs.writeFileSync(file, ['# Page', '', `One ${EM} two.`, '', '## Why this exists', ''].join('\n'));
    const run = spawnSync(process.execPath, [SCRIPT, file], { cwd: REPO_ROOT, encoding: 'utf8' });
    expect(run.status).toBe(1);
    expect(run.stderr).toMatch(/page\.md:3: em dash/);
    expect(run.stderr).toMatch(/page\.md:5: heading or section named "Why this exists\/matters"/);
  });

  // #999 — a named file that does not exist was counted and passed.
  it('exits 2 and names a file that does not exist', () => {
    const dir = tempDir('hma-docs-prose-');
    const missing = path.join(dir, 'no-such-file.md');
    const run = spawnSync(process.execPath, [SCRIPT, missing], { cwd: REPO_ROOT, encoding: 'utf8' });
    expect(run.status).toBe(2);
    expect(run.stderr).toContain(`${missing}: no such file`);
    expect(run.stdout).toBe('');
  });
});
