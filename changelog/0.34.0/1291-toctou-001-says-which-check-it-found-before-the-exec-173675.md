---
type: fixed
issue: 1291
---
#### `TOCTOU-001` says which check it found before the exec (#1291)

- **`secure`: a path check followed by an exec is no longer described as a checksum or
  signature verification.** On a file that calls `existsSync(TOOL)` and then `spawn(TOOL, [])`,
  the finding read `File is verified (checksum/signature) and then used (executed/loaded)`, and
  its fix said to verify and load in a single locked operation. The description, message, fix
  and guidance now say that a path was checked, with which kind of call, and that the same
  variable was then executed or imported. The fix is to keep the file and the directories above
  it writable only by trusted users, and to run or import the file directly and handle the error.
  A checksum or signature verification followed by an exec keeps its texts, and a file with both
  gets both. `explain TOCTOU-001` covers both cases. Only the wording changed: the findings,
  their severity, their lines and the score are the same. Regression:
  `__tests__/hardening/toctou-text-names-the-measured-shape.test.ts`.
