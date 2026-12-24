---
type: fixed
issue: 426
---
#### LOG-003 names the world-readable log, and `secure` lists and scores it (#426)

- LOG-003 checks the mode of `app.log`, `error.log`, `debug.log` and
  `access.log` at the root of the tree and fails, at medium, when one is
  world-readable. The failing finding now carries the first world-readable
  log in `file` and every one of them in `details.files`. On a webapp, API or
  MCP tree `secure` lists it under the file, counts it in the `audit`
  category and scores it: an API tree holding a `package.json` and a 644
  `app.log` reads 84/100 with `Log File Permissions` under `app.log`, where
  it read 88/100 with the finding in `allFindings` of `--json` only. On every
  project type the failing record in `allFindings` carries the file. A
  passing LOG-003 names no file, as before.
- Now that the finding names files, the `.hmaignore` rules of the person who
  runs the scan apply to it as they do to PERM-001. A run that applies a path
  rule to every log the finding names reports LOG-003, with its count and
  severity, under `outOfScope`, in the `hmaignore` entry of the rule that
  matched and on the `Scope` line of the text report; a path rule for some of
  the logs leaves the finding on the others. `--ignore LOG-003` and
  `!LOG-003` are reported under `suppressed` and stay in the score.
