---
type: added
---
- `secure` prints a `Verify:` line under DEP-001 (Dependency Lock File) and
  SANDBOX-001 (Container Isolation). Both report that a file is absent, so
  the command tests for that file and says so:
  `test -e <target>/package-lock.json || echo "package-lock.json absent"`,
  and the same with `Dockerfile` for SANDBOX-001. The path is joined to the
  scan target, so the command runs from any directory.
