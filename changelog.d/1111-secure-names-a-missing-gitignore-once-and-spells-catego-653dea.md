---
type: fixed
issue: 1111
---
#### `secure` names a missing `.gitignore` once and spells categories one way, and the `secure-nemoclaw` counts add up (#1111)

- `hackmyagent secure` on a project with no `.gitignore` printed
  `Missing .gitignore in .gitignore.` on its Verdict line. The line now reads
  `Missing .gitignore.` The finding, its severity, its entry in the Findings
  list and its `file` in `--json` are as before.
- The `secure` Findings table, shown when a scan has more than 20 findings,
  printed `Prompt Security` and `Credential Protection` beside `skill`, `git`
  and `config`. Every category now prints in lower case with hyphens
  (`prompt-security`, `credential-protection`, `monitoring-and-response`),
  and a category that was spelled two ways is counted in one row. The
  severity counts and the `category` of each finding in `--json` are as
  before.
- `hackmyagent secure-nemoclaw` printed `Checks: 53 total | 60 issues |
  0 passed` on a tree where `--json` said `totalChecks: 60`. The total on
  the line is now the one `--json` reports. A record of a check that
  measured nothing is counted as `not applicable`, shown on the line when
  there is one and always in the new `notApplicable` field of `--json`, so
  issues, passed and not applicable add up to the total.
