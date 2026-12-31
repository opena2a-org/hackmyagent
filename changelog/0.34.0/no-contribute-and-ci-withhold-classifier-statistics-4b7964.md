---
type: fixed
---
#### `--no-contribute` and `--ci` now turn off the classifier statistics of a run

- With the contribution setting on, `secure` with `--no-contribute` or `--ci`
  still posted one row per file the local classifier read to
  `<Registry>/api/v1/nanomind/telemetry`: `contentType`, `contentHash` (the
  SHA-256 of the file's content), `classification`, `confidence`, `verdict`,
  `modelVersion` and `timestamp`. `check --ci` did the same. Such a run now
  posts none. `--ci --contribute` still sends them when the contribution
  setting is on, and `--contribute` without that setting still sends none.
