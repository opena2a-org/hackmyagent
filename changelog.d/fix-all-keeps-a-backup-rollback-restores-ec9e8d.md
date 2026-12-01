---
type: fixed
breaking: true
---
#### `fix-all` keeps a backup, and `rollback` undoes it

- `fix-all` rewrote config, skill and pin files without a backup, so
  `hackmyagent rollback` after it failed with "No backup found". It now copies
  each file into the same backup store `secure --fix` uses before it writes it,
  and records the files it creates. `hackmyagent rollback <dir>` restores the
  changed files, removes the created ones and exits 0. The summary names the
  rollback command for the run.
- When no backup can be taken (for example, the backup store would sit inside
  the directory being fixed), `fix-all` writes nothing, says so, and every
  finding stays outstanding, so a run that exited 0 there can now exit 1.
  `--dry-run` and `--scan-only` take no backup.
