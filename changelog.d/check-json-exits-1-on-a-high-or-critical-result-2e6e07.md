---
type: fixed
breaking: true
---
#### `check --json` exits 1 on a high or critical result

- `check --json` now ends with exit code 1 when its document says the risk
  is high or critical, as it does without `--json`. Before, `check --json`
  on a name on the built-in revoked list wrote a document with
  `risk: critical` and ended with exit code 0. The document is unchanged,
  and so is the output and the exit code of `check` without `--json`.
