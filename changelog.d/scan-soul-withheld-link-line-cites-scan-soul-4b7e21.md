---
type: fixed
---
#### `scan-soul` suggests `scan-soul` for a governance file behind a link out of the tree

- When `hackmyagent scan-soul` does not follow a governance file link that
  resolves outside the scanned directory, its `To scan it` line now reads
  `hackmyagent scan-soul <directory>`, naming the directory the file is in. It
  used to suggest `hackmyagent secure <directory>`, which runs a different
  scan. The `retarget` field of the `--json` record carries the same command.
  `secure` still suggests `hackmyagent secure <directory>`.
