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
  `SCAN-UNREAD-001` finding, count it in `coverage.unreadableInputs`, and exit
  2 unless a finding already settles exit 1.
- The record now covers every regular file the semantic analyzer's file walk
  reaches, whether or not the analyzer compiles it: documents, files of any
  other extension or none, test files, empty files and files over 1 MB.
  Each is opened and closed without reading its contents, so the examined-file
  count of a readable tree is unchanged.
