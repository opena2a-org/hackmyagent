---
type: fixed
issue: 999
---
#### The `UNICODE-STEGO-005` Fix command runs as printed (#999)

- `UNICODE-STEGO-005` printed a `node -e` command that put the file path inside
  the double-quoted script, so pasting it failed with `ReferenceError`. The path
  is now an argument, and the command lists the file's non-ASCII code points.
  A file name that cannot be shown truthfully in a shell command gets a sentence
  instead of a command.
