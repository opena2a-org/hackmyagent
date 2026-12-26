# Changelog fragments

Each user-visible change to HackMyAgent is recorded as a fragment: one file in
this directory. New entries go in a fragment, never in `CHANGELOG.md`. When a
release is cut, the fragments are moved into files under `changelog/<version>/`,
and [`CHANGELOG.md`](../CHANGELOG.md) receives the new version heading with a
link to each of those files. Until then a merged fragment stays here, and
only the release process removes it. A change a user of the tool cannot
observe, such as a test, CI or refactoring change, needs no fragment.

## Write a fragment

From the repository root, pass the entry text to `new` on standard input. This
records a fixed entry for issue 761:

```sh
node scripts/changelog.mjs new --type fixed --issue 761 <<'EOF'
#### The title says what changed, in terms a user of the tool knows (#761)

- The text says what a user saw before and what they see now, and names
  the command or check it concerns.
EOF
```

What `new` prints (captured from this repository's `scripts/changelog.mjs`,
2026-09-29, on a branch named `fix/761-example`; the six hex characters are
random on each run):

```text
changelog.d/761-example-6a80ff.md
```

The file it wrote in the same run:

```markdown
---
type: fixed
issue: 761
---
#### The title says what changed, in terms a user of the tool knows (#761)

- The text says what a user saw before and what they see now, and names
  the command or check it concerns.
```

Commit that file with the change. The entry can also come from a file:
`node scripts/changelog.mjs new --type fixed < /tmp/entry.md`.

- `--type` is one of `added`, `changed`, `deprecated`, `removed`, `fixed`,
  `security` or `known-issue`. The release groups fragments under one heading
  per type, in that order, with `known-issue` under `Known issues`.
- `--issue` takes one or more issue or pull request numbers, separated by
  commas. They order the entries under their heading and are not printed, so
  the text carries its own reference, such as `(#761)`.
- `--breaking` marks a change that breaks existing use, such as a changed exit
  code or a changed `--json` field. A breaking or `removed` fragment makes the
  release raise at least the minor version before 1.0.0, and the major version
  from 1.0.0 on.
  A fix counts when it changes the exit code an invocation ends with, for
  example a run that exited 0 on a wrong result and now exits 1 or 2, or a flag
  combination that was accepted and is now refused. An exit code that only a
  timing race produced is not one a script can rely on, so a fix that removes
  it does not count.
- The file name starts with the last part of the current branch name when
  that part carries one of the entry's issue numbers, as `fix/761-example`
  does for issue 761, or when the entry names no issue. On any other branch
  it starts with the entry's first issue number and the words of its first
  line, so the entry is filed under its own issue and not under a branch
  named for something else. Six random hex characters follow. The entry's
  issue numbers are those of `--issue`, or without it the `#<number>`
  references in its first line. `--name <slug>` sets the first part.

The entry text is copied as written into the release's file for its type. Its
headings are level 4 (`####`) or lower, because the file's title is a level 1
heading and a reading of the whole changelog places the entry under a level 3
type heading. A long entry starts with `#### <title> (#<number>)`; a short one
is a `- ` bullet or a paragraph.

## Where a release's entries go

`node scripts/changelog.mjs release --version X.Y.Z` moves the fragments into
the directory `changelog/X.Y.Z/` beside `CHANGELOG.md`. The files there are
named `NN-<type>.md`, such as `01-added.md` and `02-fixed.md`, numbered in the
order of the types above. A file starts with the line `# X.Y.Z: <Label>`,
followed by the entries of that type, each followed by one blank line.

A file holds at most 150,000 bytes, so that the change that cuts a release can
be read file by file. A type whose entries do not fit one file is cut between
two entries, never inside one, and its files are titled `part 1 of 2`,
`part 2 of 2` and so on. An entry that does not fit a file on its own is
refused with the name of its fragment, and the release writes nothing.

`CHANGELOG.md` receives the heading `## [X.Y.Z] - YYYY-MM-DD` and one list
line for each file: the label of its type, the number of entries it holds and
a link to it. The entries themselves are in the linked files. A section
released before these files existed keeps its entries in `CHANGELOG.md`.

The release prints the number of lines it added to `CHANGELOG.md` and the size
of each file it wrote. `node scripts/changelog.mjs check` with `--base` then
compares `CHANGELOG.md` and each of those files, byte for byte, with what the
fragments give. A file under `changelog/` changes in no other change.

## Check and preview

`node scripts/changelog.mjs check` validates every fragment in this directory,
and `node scripts/changelog.mjs preview --virtual` prints `CHANGELOG.md` with
the pending fragments in place, and with the entries of each release's files
in place of the lines that link them.
