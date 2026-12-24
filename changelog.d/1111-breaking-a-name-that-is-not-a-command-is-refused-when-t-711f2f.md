---
type: fixed
issue: 1111
breaking: true
---
#### Breaking: A name that is not a command is refused when typed with `--help` (#1111)

- `hackmyagent nosuchcommand --help` and `hackmyagent nosuchcommand -h` printed
  the top-level help on stdout and exited 0. They now print
  `error: unknown command 'nosuchcommand'` on stderr, with the same suggestion
  and hint as `hackmyagent nosuchcommand`, and exit 64, the usage exit code.
  The top-level help is no longer printed for a name that is not a command.
- `hackmyagent --help`, `hackmyagent <command> --help` and a bare `hackmyagent`
  are unchanged.
