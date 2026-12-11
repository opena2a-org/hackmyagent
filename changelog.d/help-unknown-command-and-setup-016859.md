---
type: fixed
issue: 1111
breaking: true
---
#### `<unknown> --help` exits 1, `setup` names `nanomind setup`, and `--help` lists one line per command (#1111)

- `hackmyagent bogus --help` and `hackmyagent status --help` printed the
  program help and exited 0. They now print `error: unknown command` on
  stderr and exit 1, as `hackmyagent bogus` already did.
- `hackmyagent setup` was answered `(Did you mean secure?)`. A word that is a
  subcommand of another command is now answered with the full path, such as
  `(Did you mean nanomind setup?)`, with or without `--help`.
- The Commands list of `hackmyagent --help` printed every command's full
  description, exit codes and examples, 514 lines in all. It now gives each
  command a one-line summary (83 lines); `<command> --help` still prints the
  full text.
- The `attack --local` example in `--help` said `Red-team with 164 payloads`.
  `attack --local` sends 111 at the default intensity, and the example now
  reads `Generate 111 attack payloads (default intensity)`.
