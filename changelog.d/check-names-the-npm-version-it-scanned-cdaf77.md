---
type: added
issue: 500
---
#### `check <npm package>` names the version it scanned (opena2a-org/opena2a#500)

- `hackmyagent check express` printed a score without saying which release it
  was for. The report header now starts with the version, as in
  `express  v4.21.2 · library`, and the `--json` document carries it as
  `version`, as `check pip:<package>` already did. It is read from the
  `package.json` inside the downloaded tarball. When that file states no valid
  version number, the version is left out. Findings, score and exit code do not
  change.
