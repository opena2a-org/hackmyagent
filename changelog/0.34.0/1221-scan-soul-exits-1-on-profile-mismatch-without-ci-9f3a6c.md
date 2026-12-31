---
type: fixed
issue: 1221
breaking: true
---
#### `scan-soul` exits 1 on SOUL-PROFILE-MISMATCH without `--ci` (#1221)

- A governance file whose declared or detected profile skips domains its body
  calls for was reported as a HIGH SOUL-PROFILE-MISMATCH, but `scan-soul`
  exited 1 on it only under `--ci`. It now exits 1 on the text and `--json`
  channels with or without `--ci`, and writes the
  `SOUL-PROFILE-MISMATCH HIGH:` line to stderr on every text run that has
  the finding. `scan-soul --help` lists it under exit code 1. Under `--ci`
  nothing changes.
