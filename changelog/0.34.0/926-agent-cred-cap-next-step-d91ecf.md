---
type: fixed
issue: 926
---
#### `secure` says how to have the system-prompt files past the AGENT-CRED-001 cap read (#926)

- When AGENT-CRED-001 reached its cap of 20 system-prompt files, the coverage
  reason in `secure --json` (`coverage.truncations`), the SARIF and HTML
  reports, and the `secure --verbose` coverage lines said how many prompt
  files were not read but not what to do about it. The reason now ends with
  `scan each sub-directory separately to have them read` (`it` for one file).
  The cap, the files read and the findings are unchanged.
