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
  runs the scan apply to it as they do to PERM-001, where it is reported: on a
  webapp, API or MCP tree. There, a run that applies a path rule to every log
  the finding names reports LOG-003, with its count and severity, under
  `outOfScope`, in the `hmaignore` entry of the rule that matched and on the
  `Scope` line of the text report; a path rule for some of the logs leaves the
  finding on the others. `--ignore LOG-003` and `!LOG-003` are reported under
  `suppressed` and stay in the score.
- On a library tree, and every other tree whose project type is outside the
  LOG checks, `coverage.suppressedFailures` names LOG-003 and the failing
  record on `allFindings` carries the file. That account is the same under
  every ignore entry that covers the log: with a path rule, a `path:CHECK`
  rule, the `ignorePaths` setting, a `!CHECK` rule or `--ignore`,
  `coverage.suppressedFailures` names LOG-003 as it does with no entry, and
  with an `.hmaignore` rule or `ignorePaths` the record is on `allFindings`
  with its file. The rule reads `matched: 0`, since `outOfScope` and
  `suppressed` list what an entry took out of `findings`.
- `coverage.suppressedFailures` and `coverage.unevidencedFailures` now read
  the same with and without an ignore entry for every failed finding they
  account for, not only LOG-003: NET-001 found in `mcp.json` on a library tree
  is named in `coverage.suppressedFailures` under a path rule for `mcp.json`,
  where the rule used to take it out of that list, and its record stays on
  `allFindings`.
