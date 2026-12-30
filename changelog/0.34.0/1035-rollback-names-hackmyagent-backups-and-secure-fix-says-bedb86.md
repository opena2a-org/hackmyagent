---
type: added
issue: 1035
---
#### `rollback` names `hackmyagent backups`, and a run that sets a backup store aside says so (#1035)

- Every `rollback` error that leaves nothing restored now ends with the
  same line: `To list every backup store and the directory each was last
  used for, run: hackmyagent backups`. That covers a directory with no
  backup, a path that does not exist, a store kept under the directory's
  device and inode number and another creation time, a store that could not
  be used or listed, and backup directories none of which can be used. The
  first line of each error reads as it did.
- A `.hackmyagent-backup` directory inside the project that could not be
  listed ended `rollback` with the system's `EACCES` message alone. The error
  now names that directory, says that nothing was restored, names a store
  kept under another creation time when there is one, and ends with the same
  line.
- `rollback --help` names `hackmyagent backups` and what it lists.
- When a backup store under a directory's key was not recorded for that
  directory, the next command that started a backup there moved it to
  `<key>.replaced-<time>-<random>` and printed nothing about it. The run now
  prints one `Backup store set aside:` line with the path the store was moved
  to, saying that nothing in it was deleted and that `hackmyagent backups`
  lists it. `secure --fix`, `secure-openclaw --fix`, `fix-all` and
  `harden-soul` print it on stdout in their text reports, and the line names
  which of them moved the store.
- `secure --fix` applies its fixes under every `--format`. With `--format
  sarif`, `html` or `asff`, and with `-b oasb-1 --format sarif`, `html` or
  `asp`, stdout is the document, so the line is printed on stderr.
- The store is moved before the new one is made, so the line is printed also
  when the run then took no backup and no `Backup created:` line follows: when
  the new store's directory could not be created, when its record could not
  be written, and when the backup itself failed afterwards. A `secure --fix`
  or `secure-openclaw --fix` run that ended with an error after it moved the
  store prints the line on stderr ahead of the error.
- The `Backups:` line and every `--json` run, stdout and stderr, are
  unchanged.
- The README lists `hackmyagent backups` beside `rollback`.
