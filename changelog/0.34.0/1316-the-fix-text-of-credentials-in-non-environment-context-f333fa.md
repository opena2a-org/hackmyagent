---
type: fixed
issue: 1316
---
#### The fix text of `Credentials in Non-Environment Context` no longer reads "this unknown" (#1316)

- **`secure`: the fix sentence calls a file of no known kind a file.** On a file the scanner
  gives no type, a JSON Schema for one, the Fix block of an `AST-CRED-001` finding read
  `Credentials in this unknown are exposed in version control.` It now reads `Credentials in
  this file are exposed in version control.` A file of a known kind keeps its kind in the
  sentence, as before (`Credentials in this source_code are exposed in version control.`).
  Only the wording of the fix changed: the findings, their severities and the score are the
  same. Regression: `__tests__/nanomind-core/cred-exposure-fix-unclassified-file.test.ts`.
