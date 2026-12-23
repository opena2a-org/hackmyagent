---
type: fixed
---
#### `rollback` keeps a file that was changed after the fix

- `rollback` put the copy from before the fix over every file the run had
  rewritten, whatever the file held by then. A line added to an existing
  `.gitignore` after `secure --fix` was gone after `rollback`, which printed
  `Rollback complete` and exited 0. A file the fix had created, edited the
  same way, was kept and named. A `--fix` or `harden-soul` run now records
  the sha256 of each file it rewrote, as the fix left it, and `rollback`
  compares the file with it first. A file changed since is left as it is and
  listed under `Did not restore`, with the reason. The backup is kept, since
  it holds the copy from before the fix, the report reads
  `Rollback incomplete`, and the command exits 1. Files nobody changed are
  restored as before. A backup written by an earlier version holds no such
  hash and is restored as before.
