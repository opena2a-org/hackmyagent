---
type: fixed
issue: 1003
---
#### `check <GitHub repository>` no longer says a clone timed out because of the repository's name (#1003)

- `hackmyagent check <owner>/<repo>` and `check https://github.com/<owner>/<repo>`
  printed `Error: Cloning "<owner>/<repo>" timed out (120s). The repo may be
  too large.` for any failed clone, such as an authentication failure, when
  the owner or the repository name held `timeout` or `Timeout`: the word was
  looked for in the whole error message, which starts with the `git clone`
  command line. It is now read from what git wrote to stderr, with the URLs
  and the paths git quotes taken out, so such a failure prints git's own
  error lines. A clone git gave up on with `Timeout was reached` prints the
  `timed out` lines as before. An error raised after the clone finished is
  printed as `Error: <message>` and no longer as a clone that timed out when
  its message holds the word. The exit code is 2 in every case, as before.
