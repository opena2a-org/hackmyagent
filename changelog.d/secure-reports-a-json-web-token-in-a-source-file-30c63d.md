---
type: fixed
issue: 1305
---
#### `secure` reports a JSON Web Token written into a source file (#1305)

- `secure` on a tree whose `src/a.mjs` held `export const value = "<token>"`
  printed 98/100 and exit 0, while the same file holding a Google API key
  printed 69/100 and exit 1. The token is now reported the way the Google key
  is: `AST-CRED-003` (critical, `Hardcoded secret: JSON Web Token: [REDACTED]`)
  and `AST-CRED-001` (high), both at the file and line the token sits on, for
  69/100 and exit 1. The value alone decides, under any identifier. The
  finding carries the shape and the place, and no part of the token.
- The `--static-only` line of `secure --help` now says that the credential
  checks on source files are part of semantic analysis and are not run with
  the flag.
