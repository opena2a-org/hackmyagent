---
type: fixed
issue: 588
breaking: true
---
#### `secure` and `check <local path>` record an unreadable file whatever its type (#588)

- `secure --scan-depth quick`, with or without `--static-only`, exited 0 with
  `coverage.unreadableInputs.count` 0 over a tree holding a mode-000
  `credentials.txt`. `secure` at its default depth and `check <dir>` did the
  same for a file no check reads, such as `sub/data.bin`. Each run now names
  the file in a `SCAN-UNREAD-001` finding and counts it in
  `coverage.unreadableInputs`.
- `secure` exits 2 over such a tree, as it does for every input it could not
  read. This holds when the tree also has a critical or high finding: that run
  exited 1 before and exits 2 now. The findings are still reported.
- `secure` sends nothing to the Registry from a run that exits 2, so a run over
  such a tree no longer sends what it sent before: the `--publish`,
  `--registry-report`, `--version-id` and `--ci-publish` records, the
  contribution and the classifier statistics, critical findings included. The
  `--json` document carries `measured: false`, and one line on stderr names the
  flags and the contribution that were withheld. Make the file readable and run
  again to send them.
- `check <dir>` exits 2 over such a tree, and stays at exit 1 when a critical
  or high finding is reported over the files it read.
- `check <dir>` reports `NOT MEASURED` when every input a check or the analyzer
  tried to read was unread, as before, also when the read went through
  another name of the file, such as a link to it. A file that is on the
  record only because the file walk could not open it is counted and named
  beside the risk level and the findings, which are reported as they are
  with the file readable, also over a tree where no static check read a
  file.
- In `secure` and `check <local path>` the record now covers every regular file
  the semantic analyzer's file walk reaches, whether or not the analyzer
  compiles it: documents, files of any other extension or none, test files,
  empty files and files over 1 MB. Each is opened and closed without reading
  its contents, so the examined-file count of a readable tree is unchanged.
- The record of a target `check` downloads (a package, a repository or a URL)
  is unchanged: it holds the inputs the scan's own checks could not read.
