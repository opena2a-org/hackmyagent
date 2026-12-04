---
type: fixed
issue: 1003
---
#### `check <GitHub repo>` says a clone timed out only when git said so (#1003)

- `check` of a GitHub repository whose name held `timeout` or `Timeout`
  printed `Error: Cloning "<org>/<repo>" timed out (120s).` for a clone that
  failed for another reason, such as an authentication failure. The word is
  now read from what git wrote to stderr, with the URLs and quoted paths in
  git's lines taken out, so such a failure prints git's error instead.
