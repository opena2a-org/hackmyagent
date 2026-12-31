---
type: fixed
breaking: true
---
#### `rollback` passes over a `--fix` run that changed nothing

- After `secure --fix` ran twice and the second run changed no file, the first
  `rollback` used the second run's empty backup, restored nothing, exited 0 and
  advised running it again. Now one `rollback` undoes the last run that changed
  something, removes the empty backups in front of it and prints how many.
- When the only other backups are ones `rollback` cannot read, an empty backup
  no longer makes it report a completed rollback that restored nothing: it names
  the unreadable ones and exits 1.
- Library: `HardeningScanner.rollback()` returns `emptyRunsRemoved`, the names
  of the empty backups it removed.
