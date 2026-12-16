/**
 * #588 — the release notes say that `check <dir>` carries the unread-input
 * record `secure <dir>` carries, and on which inputs.
 *
 * 0.33.0 published the state of #588 twice: `check`'s record reached the
 * inputs the semantic pass attempted, a file outside that set was "not in
 * the record yet", and `check`'s own discovery gaps "remain open and are
 * tracked with #588". A local directory target has run the checks `secure`
 * runs since #740, which put both shapes in the record on `check <dir>` and
 * moved its exit code from 0 to 2 over such a tree. The pending entries said
 * nothing of it: no entry named #588, so the next release would have shipped
 * with the 0.33.0 text as the last word on the issue, and a reader of it had
 * nothing to tell them which version records these inputs.
 *
 * The needle is the entry's own title. 0.33.0 names #588 while describing
 * the shapes as open, so a bare `#588` finds that section and passes on a
 * tree that never recorded the change.
 *
 * The figures the entry prints are the ones
 * `__tests__/cli/check-unread-record-matches-secure.test.ts` measures on the
 * built CLI: the same tree, the same three shapes, the same records.
 */

import { describe, it, expect } from 'vitest';
import { sectionRecording, virtualChangelog } from '../helpers/changelog-record';

const CHANGELOG = virtualChangelog();

const RECORD = /^#### [^\n]*check[^\n]*records every unread input[^\n]*\(#588\)/m;

/** The `####` entry that `RECORD` opens, up to the next heading of any level. */
function recordedEntry(): string {
  const section = sectionRecording(CHANGELOG, RECORD);
  const from = section.search(RECORD);
  const body = section.indexOf('\n', from) + 1;
  const next = section.slice(body).search(/^#{2,4} /m);
  const entry = next < 0 ? section.slice(from) : section.slice(from, body + next);
  expect(entry, 'the record is a title with no text under it').toMatch(/\n- /);
  return entry;
}

/** Hard-wrapped entry text read as one line. */
function unwrap(text: string): string {
  return text.replace(/\s+/g, ' ');
}

/** The released section for `version`, heading included. */
function releasedSection(version: string): string {
  const from = CHANGELOG.indexOf(`## [${version}]`);
  expect(from, `the ${version} heading is gone from CHANGELOG.md`).toBeGreaterThan(0);
  const next = CHANGELOG.slice(from + 1).search(/^## \[/m);
  return next < 0 ? CHANGELOG.slice(from) : CHANGELOG.slice(from, from + 1 + next);
}

describe('#588: the release record for the unread-input record on check <dir>', () => {
  it('sits in a section newer than 0.33.2, and in none at or below it', () => {
    // Newest first: everything above the 0.33.2 heading is [Unreleased] or a
    // later release. The record stays there through every later release cut.
    const cut = CHANGELOG.indexOf('## [0.33.2]');
    expect(cut, 'the 0.33.2 heading is gone from CHANGELOG.md').toBeGreaterThan(0);
    expect(
      RECORD.test(CHANGELOG.slice(0, cut)),
      'no section newer than 0.33.2 records the unread-input record on check <dir> under #588',
    ).toBe(true);
    expect(
      RECORD.test(CHANGELOG.slice(cut)),
      '0.33.2 or an older section records the change, and none of them carried it',
    ).toBe(false);
  });

  it('states the scope: what an unread input is, on which commands, and what it settles', () => {
    const entry = unwrap(recordedEntry());
    expect(entry).toContain('`check <dir>`');
    expect(entry).toContain('`secure <dir>`');
    expect(entry).toContain('`coverage.unreadableInputs`');
    expect(entry).toContain('every file a check tried to open');
    expect(entry).toContain('every directory a check tried to list');
    expect(entry).toContain('`SCAN-UNREAD-001`');
    expect(entry).toMatch(/settles exit 2 unless a high or critical finding already settled exit 1/);
  });

  it('prints the measured record for each shape, and the empty record once the mode is restored', () => {
    const entry = unwrap(recordedEntry());
    // A file outside the set the semantic pass compiles.
    expect(entry).toContain('`credentials.txt` at mode 000');
    expect(entry).toContain('`{"count":1,"codes":{"EACCES":1},"directories":0}`');
    // A directory the run could not list, and the one 0.33.0 named for `check`.
    expect(entry).toContain('`private/` at mode 000');
    expect(entry).toContain('`dist/` at mode 000');
    expect(entry).toContain('`{"count":1,"codes":{"EACCES":1},"directories":1}`');
    expect(entry).toContain('`{"count":0,"codes":{},"directories":0}`');
    expect(entry).toMatch(/both exit 2/);
  });

  it('says which exit code a script read before and which it reads now', () => {
    expect(unwrap(recordedEntry())).toMatch(/read exit 0 from `check <dir>` over such a tree now reads exit 2/);
  });

  it('0.33.0 records both shapes as open under #588', () => {
    // What the entry's second bullet rests on, read from the published
    // section itself: 0.33.0 did not close the issue for `check`.
    const released = unwrap(releasedSection('0.33.0'));
    expect(released).toMatch(
      /a file the semantic compiler never selects as a candidate, lost at quick depth on both commands — is not in the record yet/,
    );
    expect(released).toMatch(
      /`check`'s own discovery gaps \(a non-candidate file, a directory it cannot list\) remain open and are tracked with #588/,
    );
  });
});
