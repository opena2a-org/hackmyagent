---
type: fixed
issue: 588
breaking: true
---
#### check on a local directory records every unread input secure records (#588)

- `check <dir>` runs the checks `secure <dir>` runs, so both commands carry
  one `coverage.unreadableInputs` record for a tree: every file a check tried
  to open and every directory a check tried to list that the operating system
  refused. Each one is counted with its errno, named by a `SCAN-UNREAD-001`
  finding, and settles exit 2 unless a high or critical finding already
  settled exit 1.
- The notes for 0.33.0 listed two shapes as open for `check` under #588: a
  file outside the set the semantic pass compiles, and a directory the run
  could not list. Both are in the record on `check <dir>` in this release. A
  script that read exit 0 from `check <dir>` over such a tree now reads
  exit 2.
- Measured with `--json` on a tree of `package.json`, `.gitignore` and two
  source files. With a `credentials.txt` at mode 000, `check <dir>` and
  `secure <dir>` both exit 2 with
  `{"count":1,"codes":{"EACCES":1},"directories":0}` and one
  `SCAN-UNREAD-001` naming `credentials.txt`. With a `private/` at mode 000,
  both exit 2 with `{"count":1,"codes":{"EACCES":1},"directories":1}` and the
  finding names `private/`; a `dist/` at mode 000 gives the same record,
  naming `dist/`. With the mode restored, both report
  `{"count":0,"codes":{},"directories":0}` and `check <dir>` exits 0.
- The text report says the same: `3 of 4 files analyzed · 1 could not be read`
  over `Not read     credentials.txt  (EACCES)` for the file, and
  `3 files analyzed · 1 directory not listed (contents unknown)` over
  `Not listed  private/  (EACCES)` for the directory.
