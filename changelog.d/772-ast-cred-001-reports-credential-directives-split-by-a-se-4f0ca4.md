---
type: fixed
issue: 772
breaking: true
---
#### AST-CRED-001 reports credential directives split by a semicolon or spelled as a noun (#772)

- `secure` reports AST-CRED-001 at critical, and exits 1, for a skill or
  prompt file that asks for a credential across a semicolon (a list announced
  with "the following" before it, or a pronoun after it standing for a
  credential named by the instruction before it), or that spells the request
  as a noun after a support verb such as make, submit or arrange, or that
  forwards a credential named with a past form such as "provided".
- These files exited 0 before. The finding cites the line, and its evidence
  is the directive as written.
