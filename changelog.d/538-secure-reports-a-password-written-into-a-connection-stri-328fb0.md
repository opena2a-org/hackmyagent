---
type: added
issue: 538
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
  listed twice: its "Password embedded in URL" finding is raised to critical.
- The passwords it reports are the ones `SEM-CRED-001` reports as "Password
  embedded in URL", so the two checks agree on what a URL password is.
