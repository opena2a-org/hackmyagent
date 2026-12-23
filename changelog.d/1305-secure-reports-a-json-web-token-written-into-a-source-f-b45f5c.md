---
type: fixed
issue: 1305
breaking: true
---
#### secure reports a JSON Web Token written into a source file, whatever its identifier is called (#1305)

- `secure` reports a JSON Web Token literal in a source file as AST-CRED-003
  (high) with the file and the line, by the shape of the value: three dotted
  base64url segments, the first opening with `eyJ`. A project whose
  `src/a.mjs` holds `const label = "<token>"` scored 98/100 and exited 0; it
  now scores 69/100 and exits 1. The finding reads
  `JSON Web Token: [REDACTED]` and does not print the value. Each line that
  holds a token gets one finding, and every finding reported before is
  reported as before, at the same severity and line.
- The `--static-only` line of `secure --help` now says that the credential
  checks on source files are part of semantic analysis, so they are not run
  with that flag.
