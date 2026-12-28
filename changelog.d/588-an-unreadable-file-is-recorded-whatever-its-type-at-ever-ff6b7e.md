---
type: fixed
issue: 588
breaking: true
---
#### An unreadable file is recorded whatever its type, at every scan depth (#588)

- `secure --scan-depth quick`, with or without `--static-only`, exited 0 with
  `coverage.unreadableInputs.count` 0 over a tree holding a mode-000
  `credentials.txt`, and `check <dir>` did the same for one below the top
  level, such as `sub/notes.txt`. Both now name the file in a
  `SCAN-UNREAD-001` finding and count it in `coverage.unreadableInputs`.
- Exit codes over such a tree: `secure` exits 2, also when the tree holds a
  critical or high finding, where the run exited 1 before. `check` exits 2,
  and stays at exit 1 when a critical or high finding is reported over the
  files it read.
- `check` reports `NOT MEASURED` when every input a check or the analyzer
  tried to read was unread, as before, also when the read went through
  another name of the file, such as a link to it. A file that is on the
  record only because the file walk could not open it is counted and named
  beside the risk level and the findings, which are reported as they are
  with the file readable, also over a tree where no static check read a
  file.
- The record now covers every regular file the semantic analyzer's file walk
  reaches, whether or not the analyzer compiles it: documents, files of any
  other extension or none, test files, empty files and files over 1 MB.
  Each is opened and closed without reading its contents, so the examined-file
  count of a readable tree is unchanged.
