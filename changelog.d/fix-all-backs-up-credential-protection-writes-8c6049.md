---
type: fixed
breaking: true
---
#### Breaking: `rollback` after `fix-all` restores the files Credential Protection rewrote

- `fix-all` rewrote config files (step 1, Credential Protection) with no
  backup, so `rollback` afterwards found nothing to restore and exited 1.
  The step now copies each file into a backup before it rewrites it, and
  records a file it creates (`.env.example`), so `rollback` puts the rewritten
  files back, removes the created one and exits 0. The summary prints the
  `rollback` command when a backup was kept.
- A file the backup cannot cover, or any file when no backup can be started,
  is not written: it is printed as `FIX-WRITE-FAILED` with the reason, listed
  in `writeFailures` under `--json`, and its finding stays in Remaining
  Issues. Such a run rewrote the file and exited 0 before; it now exits 1, as
  it does for a write the filesystem refuses.
- `--dry-run`, `--scan-only` and a run that rewrites nothing take no backup.
- File Signing and Skill Safety Scanner (steps 3 and 4) still write with no
  backup, and `rollback` does not undo them. `fix-all --help` and the summary
  say so.
- Library: `FixOptions.beforeWrite` is asked before each file Credential
  Protection writes, and `HardeningScanner.ensureExternalBackupCovers()` is
  the gate `fix-all` answers it with.
