---
type: changed
---
#### `check-metadata` counts as semantic the check ids the NanoMind analyzers emit

- `hackmyagent check-metadata --json` reported `semanticChecks: 45`, every `AST-` and `SEM-`
  id in the check taxonomy, while the README and `docs/SECURITY_CHECKS.md` state 29 NanoMind
  semantic checks, the distinct check ids the seven analyzers emit. It now reports
  `semanticChecks: 29`, that same set: the 26 `AST-` ids and `UNICODE-STEGO-001`, `-004` and
  `-005`, which the stego analyzer emits. Those three were counted as static checks and are
  now counted as semantic only.
- The 19 `SEM-` ids come from the rule-based structural layer, which runs no analyzer, and are
  now counted as static checks. `staticChecks`, the static count on the scan `Checks` line
  and the docs go from 261 to 277, and `staticCategories` from 67 to 71.
  The total stays 306 checks across 82 categories. The `severityNote` names `SEM-*` as
  structural checks.
- Only the counts change: every check runs as before, and findings, severities, scores and
  exit codes do not change. A test reads the analyzers' emission sites and holds
  `semanticChecks` to the distinct ids they emit, and holds the static and semantic catalogs
  apart. Tests: `__tests__/hardening/check-count-consistency.test.ts`,
  `__tests__/hardening/checkid-census.test.ts`.
