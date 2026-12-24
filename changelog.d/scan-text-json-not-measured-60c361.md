---
type: fixed
---
- `scan-text --json` on a file that does not exist or cannot be read now writes
  a JSON document to stdout with `measured: false`, `exitCode: 2` and the reason
  under `coverage`, as `secure --json` does for a missing target. It has no
  `findings` key, because no text was scanned. Before, stdout was empty, so a
  caller could not parse the result. The exit code is still 2, and the error
  line is still on stderr.
