---
type: fixed
issue: 1111
breaking: true
---
#### A help flag beside a command that does not exist is refused with the usage exit code (#1111)

- `hackmyagent nosuchcommand --help` printed the whole top-level help and
  exited 0, while `hackmyagent nosuchcommand` was refused. Both now print
  the same `error: unknown command 'nosuchcommand'` on stderr, with the
  same suggestion for a near miss, print nothing on stdout, and exit 64.
  The same holds for `-h`, and for the help flag ahead of the name
  (`hackmyagent --help nosuchcommand`).
- The rule: when the first argument that is not an option is not a command,
  an alias or `help`, the line is refused as it is without the help flag. An
  empty first argument is no exception: `hackmyagent "" --help`, which a
  script gets from an unset variable, exits 64 with `error: unknown command
  ''` as `hackmyagent ""` does, where it printed the top-level help and
  exited 0.
- Unchanged: `hackmyagent --help` and `hackmyagent -h` alone, `hackmyagent
  help`, `hackmyagent <command> --help`, and `hackmyagent` with no argument
  print the help they printed before and exit 0.
