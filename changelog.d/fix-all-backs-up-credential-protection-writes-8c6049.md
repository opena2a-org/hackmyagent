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
- A config file, or `.env.example`, reached through a symbolic link is
  written only where the link stays inside the directory: the file the link
  names is rewritten, the link stays a link, and `rollback` restores the
  file. Where the link, or a directory above the file, leaves the directory,
  or the link points at nothing, the file is not written: it is printed as
  `FIX-WRITE-FAILED` with that reason and its finding stays in Remaining
  Issues. Such a file was rewritten before, or its link was replaced by a
  regular file.
- The summary of a run that kept a backup no longer says `fix-all` stores
  nothing. It says a copy of each rewritten file, with its credentials, is
  kept in the backup store, prints the backup's directory and the `rollback`
  command that puts the files back from it, and says how to remove the
  copies: set each value in the environment, then delete that directory;
  `backups` lists each backup store with the command that deletes it. Under
  `--json` the new `backup` field holds the directory as `path`, and is
  `null` when the run kept no backup.
- Two listed config names that are one file, such as `config.json` a link to
  `mcp.json` in the same directory: the link stays a link, the backup holds
  one copy of the file, and `rollback` restores the file as it was before the
  first write. Before, the link was replaced by a regular file and each name
  was rewritten on its own. Each write replaces one key of a kind. A file
  holding one key is rewritten once, and the `CRED-001` findings under both
  names leave Remaining Issues, as they did before. A file holding two keys of
  one kind is rewritten under each name in turn, one key for each write: both
  keys are removed, the findings for both leave Remaining Issues under both
  names, and the fix line counts each key once (`Replaced 2 hardcoded
  credential(s)`). A third key of that kind stays in the file and stays in
  Remaining Issues under both names.
- A `CRED-004` finding stays in Remaining Issues for a file that was not
  written, when another file with the same finding was.
- `--dry-run`, `--scan-only` and a run that rewrites nothing take no backup.
  That includes a run whose only write the filesystem refused after the copy
  was taken: `fix-all` and `harden-soul` now remove that backup, so `rollback`
  undoes the fix before it and not a step that changed nothing.
- File Signing and Skill Safety Scanner (steps 3 and 4) still write with no
  backup, and `rollback` does not undo them. `fix-all --help` and the summary
  say so.
- Library: `FixOptions.beforeWrite` is asked before each file Credential
  Protection writes, with the path the write lands on, and
  `HardeningScanner.ensureExternalBackupCovers()` is the gate `fix-all`
  answers it with. The gate answers false for a path that does not resolve to
  a place inside the directory. `FixOptions.onWriteFailed` receives a third
  argument, `filesystem`, `refused` or `uncontained`, saying who refused.
