---
type: fixed
issue: 504
---
#### `fix-all` reports every vendor credential shape that `secure` reports in a source file (#504)

- `fix-all` and `fix-all --scan-only` report CRED-005 at critical, and exit 1,
  for a GitHub OAuth, server or user-to-server token, a GitHub fine-grained
  token, a Hugging Face, GitLab or npm token, a Stripe test key, or an OpenAI
  key with a 32 to 47 character body in a source file such as `src/agent.py`.
  Before, `fix-all` exited 0 on a tree whose only credential was one of
  these in source, while `secure --ci` exited 1 on the same tree for all but
  the Stripe test key.
- Source files are reported and left unchanged: `fix-all` does not rewrite
  them. `fix-all --help` now says so.
