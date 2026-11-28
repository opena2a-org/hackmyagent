---
type: fixed
issue: 543
breaking: true
---
#### secure reports a quoted password assigned to a password-named key (#543)

- `secure` reported no credential finding and exited 0 on a file whose only
  credential was a quoted string assigned to a key such as `DB_PASSWORD`. A key whose name ends in
  `password`, `passwd` or `passphrase`, followed by `=`, `:`, `:=` or `=>` and
  a quoted value on the same line, now raises AST-CRED-003 (high) at the
  value's line, and the scan exits 1. This covers source files, JSON and YAML
  config, `.env` files and documents alike.
- The finding names the key and prints `[REDACTED]` in place of the value.
- The finding is reported whatever else the file says: a comment or rule in
  the same file about credential handling, a fixture or placeholder word, or a
  test or documentation path does not lower or remove it.
