---
type: fixed
breaking: true
---
#### Credential findings cite the line the key is on

- AST-CRED-001 (Credentials in Non-Environment Context) now cites the line of the leftmost credential value the scan matched, at the offset it recorded. Before, it cited the first credential-shaped text in the file, so a SHA-256 digest on a line above a key was cited in the key's place. Its evidence is now the masked value on that line.
- An AWS secret access key whose value holds a `/` is now reported as AST-CRED-003 (Hardcoded Secret Detected), CRITICAL, with its line and a `Verify:` command. Before, the file got no finding for it, so a scan of a tree holding only such a key can now exit 1 where it exited 0.
