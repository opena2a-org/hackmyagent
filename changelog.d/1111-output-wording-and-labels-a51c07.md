---
type: fixed
issue: 1111
breaking: true
---
#### `scan-soul --json` drops the letter grade, and `secure` and `secure-nemoclaw` correct their labels and counts (#1111)

- `hackmyagent secure` on a project with no `.gitignore` printed
  `Missing .gitignore in .gitignore.` on its Verdict line. The line now reads
  `Missing .gitignore.` The finding and its `file` in `--json` are unchanged.
- The `secure` Findings table printed `Prompt Security` and `Credential
  Protection` beside `skill`, `git` and `config`. Every category now prints
  in lower case with hyphens (`prompt-security`, `credential-protection`),
  and categories that differed only in case or spacing share one row.
  `check-metadata -d <dir>` writes the categories it takes from findings
  the same way.
- `hackmyagent secure-nemoclaw` printed `Checks: 53 total | 60 issues |
  0 passed` while `--json` said `totalChecks: 60`. The total now counts the
  same list as the issues and passed counts. A check that does not apply
  is counted as `not applicable` on the line and in a new `notApplicable`
  field of `--json`, so the three counts add up to the total.
- `hackmyagent scan-soul --json` carried `"grade": "F"`, a letter grade no
  other output prints for the same scan. The `grade` key is removed from
  `scan-soul --json` and from `govResult` in `secure -b oasb-2 --format
  json`. Use `score`, `level` and `conformance` instead.
