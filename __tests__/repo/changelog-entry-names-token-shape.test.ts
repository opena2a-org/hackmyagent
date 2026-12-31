/**
 * HMA-16: no file under changelog.d/ has a name the token-shape pattern
 * matches.
 *
 * The token-shape guard (`__tests__/helpers/token-shape-guard.ts`) reads the
 * lines of every file and no file name. A release writes one line into
 * CHANGELOG.md for each entry, a link that carries the entry's file name, so
 * a name the pattern matches becomes a matching line of CHANGELOG.md at the
 * release and the guard fails there, long after the entry merged. This test
 * holds the name to the pattern on the day the entry is added.
 *
 * An entry name is lower-case letters, digits and hyphens, so a slug needs no
 * unusual text to match: a word that ends in the two letters before a hyphen,
 * with twenty more characters after it, is enough.
 *
 * A release moves every entry to changelog/X.Y.Z/ and leaves README.md alone
 * in changelog.d/. The read holds then too: it asks for README.md and for no
 * count of entries.
 *
 * NOTHING in this file spells a matching name as a source literal: every one
 * is joined from its parts at run time, so this file passes the guard that
 * walks it.
 */
import { describe, it, expect } from 'vitest';
import { mkdirSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { tempDir } from '../helpers/temp-dir';
import { TOKEN_SHAPE_PATTERN_SOURCE } from '../helpers/token-shape-guard';

const ROOT = path.join(__dirname, '..', '..');
const FRAGMENT_DIR = path.join(ROOT, 'changelog.d');

/** Every file under `dir`, as its path below `dir` with `/` between the parts. */
function filesUnder(dir: string, below = ''): string[] {
  return readdirSync(path.join(dir, below), { withFileTypes: true }).flatMap((entry) => {
    const rel = below ? `${below}/${entry.name}` : entry.name;
    if (entry.isDirectory()) return filesUnder(dir, rel);
    return entry.isFile() ? [rel] : [];
  });
}

/** One message for each file under `dir` whose name the token-shape pattern matches. */
function matchingNames(dir: string): string[] {
  const pattern = new RegExp(TOKEN_SHAPE_PATTERN_SOURCE);
  return filesUnder(dir)
    .filter((rel) => pattern.test(rel))
    .sort()
    .map(
      (rel) =>
        `changelog.d/${rel}: the file name matches the token-shape pattern. The release writes each ` +
        `entry's file name into CHANGELOG.md, where the token-shape guard would count that line. ` +
        `Rename the file`,
    );
}

/** Entry names the pattern matches, each joined from parts so that no line here holds one. */
const MATCHING_NAMES: ReadonlyArray<readonly [string, string]> = [
  ['a key prefix written out in the slug', ['12-reports-an-', 's', 'k-', 'key-with-a-longer-body-0a1b2c.md'].join('')],
  ['a word that ends in the same two letters', ['12-lowers-the-ri', 's', 'k-', 'of-a-late-release-failure-0a1b2c.md'].join('')],
  ['a chat token prefix in the slug', ['12-masks-an-', 'xo', 'xb-', 'token-in-the-report-0a1b2c.md'].join('')],
];

describe('HMA-16: no changelog entry file name matches the token-shape pattern', () => {
  it('HMA-16.AC9 no file under changelog.d/ has a name the pattern matches, because the release writes each name into CHANGELOG.md', () => {
    expect(filesUnder(FRAGMENT_DIR)).toContain('README.md');
    expect(matchingNames(FRAGMENT_DIR)).toEqual([]);
  });

  it.each(MATCHING_NAMES)(
    'HMA-16.AC9 plant proof, both polarities, with %s: the name fails with a message that names the file and the reason, and removing the file passes',
    (_what, name) => {
      const dir = tempDir('changelog-entry-names-');
      writeFileSync(path.join(dir, 'README.md'), 'How to add an entry.\n');
      writeFileSync(path.join(dir, '12-a-plain-name-0a1b2c.md'), '---\ntype: fixed\n---\n\n- A plain entry.\n');
      expect(matchingNames(dir)).toEqual([]);

      const planted = path.join(dir, name);
      writeFileSync(planted, '---\ntype: fixed\n---\n\n- An entry whose text matches nothing.\n');
      const red = matchingNames(dir);
      expect(red).toHaveLength(1);
      expect(red[0]).toContain(`changelog.d/${name}`);
      expect(red[0]).toContain('The release writes each entry\'s file name into CHANGELOG.md');

      rmSync(planted);
      expect(matchingNames(dir)).toEqual([]);
    },
  );

  it('HMA-16.AC9 a matching name in a folder below changelog.d/ is read too, and a matching line inside a plainly named file is not this test\'s to report', () => {
    const dir = tempDir('changelog-entry-names-');
    const name = MATCHING_NAMES[0][1];
    mkdirSync(path.join(dir, 'below'));
    writeFileSync(path.join(dir, 'below', name), '- An entry.\n');
    // The name as a line of a file is the guard's own walk; here only names are read.
    writeFileSync(path.join(dir, '12-a-plain-name-0a1b2c.md'), `- ${name}\n`);
    const red = matchingNames(dir);
    expect(red).toHaveLength(1);
    expect(red[0]).toContain(`changelog.d/below/${name}`);
  });
});
