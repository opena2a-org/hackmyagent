---
type: fixed
issue: 1305
breaking: true
---
#### secure reports a JSON Web Token written into a source file, whatever its identifier is called (#1305)

- `secure` reports a JSON Web Token literal in a source file as AST-CRED-003
  (high), with the file and the line, by the shape of the value. A project
  whose `src/a.mjs` holds `const label = "<token>"` scored 98/100 and exited
  0; it now scores 69/100 and exits 1. The finding reads
  `JSON Web Token: [REDACTED]` and does not print the value. Every finding
  reported before is still reported, at the same severity and line.
- With `--nanomind`, a source file that holds such a token is still read by
  the coverage sweep, and an escalation for it is still reported. The
  per-finding analysis, which covers ten findings, takes up the token's
  finding after the other findings of the same severity.
- The score counts in full the three findings of highest weight from one
  check, whatever order the files are read in, and each further finding of
  that check at a tenth of its weight. It counted in full the first three
  read, so three high findings read before three critical ones of the same
  check gave a higher score than the three critical ones alone. A project
  of three source files that each hold a Google API key scores 44/100; with
  three JSON Web Tokens in a file read before them it scores 43/100. A tree
  whose check has
  findings of different severities in more than three places can score lower
  than before; no tree scores higher. `docs/SECURITY_CHECKS.md` states the
  rule.
- The `--static-only` line of `secure --help` now says: "The AST-CRED checks,
  which read source files as code, are part of semantic analysis and are not
  run with this flag".
