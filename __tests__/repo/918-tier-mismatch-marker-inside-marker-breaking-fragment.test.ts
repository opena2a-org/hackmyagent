/**
 * #918 — the fragment recording SOUL-TIER-MISMATCH for a tier marker written
 * inside another marker carries `breaking: true`.
 *
 * `changelog.d/README.md` counts a fix as breaking when it changes the exit
 * code an invocation ends with, and the release reads that field to decide
 * whether the minor or major number must rise. For a governance file of that
 * shape that passes its critical controls, five invocations now end with
 * exit 1 where they ended with exit 0 (measured on the built CLI in
 * `__tests__/cli/scan-soul-tier-mismatch-exit-codes.test.ts`), so the
 * fragment carries the field and names each invocation.
 *
 * The fragment is found by its own title, not by its issue number: #918 has
 * several pending fragments, and one of them being breaking says nothing
 * about this one. Once the release has moved the entry out of `changelog.d/`,
 * the version rule has been applied and the entry is read in the changelog as
 * a reader follows it: `CHANGELOG.md` with the entries of the files it links.
 */
import { describe, it, expect } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { virtualChangelog } from '../helpers/changelog-record';

const ROOT = path.join(__dirname, '..', '..');
const FRAGMENT_DIR = path.join(ROOT, 'changelog.d');
const TITLE = /^#### .*SOUL-TIER-MISMATCH is raised for a tier marker written inside another marker \(#918\)$/m;

/** Each invocation whose exit code the change moved from 0 to 1. */
const INVOCATIONS = [
  '`scan-soul --ci`',
  '`scan-soul --json --ci`',
  '`scan-soul --fail-below`',
  '`scan-soul --json --fail-below`',
  '`secure -b oasb-2 --fail-below`',
];

interface Fragment { name: string; frontMatter: Map<string, string>; body: string }

function pendingFragments(): Fragment[] {
  return readdirSync(FRAGMENT_DIR)
    .filter((n) => n.endsWith('.md') && n !== 'README.md')
    .map((name) => {
      const lines = readFileSync(path.join(FRAGMENT_DIR, name), 'utf8').split('\n');
      const close = lines.indexOf('---', 1);
      const frontMatter = new Map<string, string>();
      if (lines[0] === '---' && close > 0) {
        for (const l of lines.slice(1, close)) {
          const m = /^([A-Za-z_-]+): (.*)$/.exec(l);
          if (m) frontMatter.set(m[1], m[2]);
        }
      }
      return { name, frontMatter, body: lines.slice(close + 1).join('\n') };
    });
}

describe('#918: the SOUL-TIER-MISMATCH marker-inside-marker fragment is breaking', () => {
  const recording = pendingFragments().filter((f) => TITLE.test(f.body));

  it('the entry is pending in changelog.d/ or released in CHANGELOG.md', () => {
    if (recording.length > 0) {
      expect(recording.map((f) => f.name)).toHaveLength(1);
      return;
    }
    // Read as a reader follows it: a release holds its entries in the files CHANGELOG.md links.
    expect(virtualChangelog()).toMatch(TITLE);
  });

  it('while pending, it is a fixed entry for #918 that carries breaking: true', () => {
    for (const f of recording) {
      expect(f.frontMatter.get('type'), f.name).toBe('fixed');
      expect(f.frontMatter.get('issue'), f.name).toBe('918');
      expect(
        f.frontMatter.get('breaking'),
        `${f.name} records a change of exit code from 0 to 1 and does not carry "breaking: true"; ` +
          'changelog.d/README.md counts a fix that changes an exit code as breaking',
      ).toBe('true');
    }
  });

  for (const invocation of INVOCATIONS) {
    it(`while pending, it names ${invocation} as an invocation that now exits 1`, () => {
      for (const f of recording) {
        expect(f.body, f.name).toContain(invocation);
        expect(f.body, f.name).toMatch(/exit(ed)? 0/);
        expect(f.body, f.name).toMatch(/exits? 1/);
      }
    });
  }
});
