---
type: added
issue: 538
breaking: true
---
#### secure reports a password written into a connection-string URL (#538)

- A postgres, mysql, mongodb or redis connection-string URL whose user part
  carries a password, written between the user name and the host, now raises
  AST-CRED-003 (critical) in source, configuration and documentation files
  alike. The finding names the shape as a connection string password and
  prints `[REDACTED]` in place of the value. A Redis URL with a password and
  no user name is reported too.
- The finding is one per URL, at the URL's line, beside the other findings of
  the file, which keep their line, severity and count.
- A URL that `SEM-CRED-001` already reports at the same file and line is not
  listed twice: its "Password embedded in URL" finding is raised to critical
  and names the other check, as `Check: SEM-CRED-001 · also reported by
  AST-CRED-003 (1 finding)` in the text report and as `alsoReportedBy` in
  `--json`, `--format sarif`, `--format html` and `--format asff`.
- The passwords it reports are the ones `SEM-CRED-001` reports as "Password
  embedded in URL", so the two checks agree on what a URL password is.
- The line `NanoMind: N artifact(s) compiled, M semantic finding(s) added`
  now counts in M the semantic findings listed as findings of their own. One
  that a static finding took in, which that finding names as "also reported
  by", is no longer counted, so M can be 0. This holds for every check, not
  only for URL passwords.
- With `--nanomind`, the coverage sweep reads the files it read before, and
  the per-finding analysis the findings it read before: the URL's finding
  takes no part in choosing them, and is analysed itself when fewer than ten
  other findings are.
- Breaking: `secure` on a project whose only critical or high finding is such
  a URL exited 0 and now exits 1.
