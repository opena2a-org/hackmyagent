---
type: fixed
issue: 918
---
#### `secure --deep` names the cause of a `SEM-LLM-NOT-ANALYZED` record in the text report, and no longer prints a failed call's raw error text (#918)

- The text report printed a `SEM-LLM-NOT-ANALYZED` record's name, its
  location and its fix, and never the cause: "Deep analysis did not run" over
  a location of `.` did not say why. Each record now carries a `Cause:` line,
  and the run-level record says that `.` is the whole scan target and how many
  files were not analyzed.
- A failed deep analysis call printed the provider's whole error body on
  stderr and in the record's message, with its newlines and terminal escape
  sequences. An HTTP error is now reported by what its status means, for
  example "the provider did not accept the API key (HTTP 401)", and the body
  is not printed. A network failure names its error code, a timeout and an
  unreadable reply have their own wording, and any other error is shown as
  one line without control characters or credential values, truncated to 160
  characters.
