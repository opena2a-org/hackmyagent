---
type: fixed
issue: 1111
breaking: true
---
#### An unknown command with `--help` is refused with exit 64 (#1111)

- `hackmyagent nosuchcommand --help` (or `-h`) printed the top-level help and
  exited 0, so a script could not tell a mistyped command from a real one. It
  now prints `error: unknown command 'nosuchcommand'` on stderr, nothing on
  stdout, and exits 64, as the same line without `--help` does.
- The rule: when the first argument that is not an option names no command,
  the help flag does not change the outcome. An empty first argument is not
  exempt: `hackmyagent "" --help`, for example from an unset variable in a
  script, exits 64 like `hackmyagent ""`.
- Unchanged: `--help` alone, `help` as the first argument,
  `<known command> --help`, and `hackmyagent` with no arguments.
