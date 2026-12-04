---
type: fixed
---
#### The integrity event log stays bounded when it cannot be rotated, and says so

- Every command records its startup integrity result in
  `~/.nanomind/integrity-events.jsonl` (or the file named by
  `NANOMIND_EVENT_CHAIN_PATH`) and moves that file to
  `integrity-events.jsonl.1` when it reaches 1 MiB. When that move failed,
  for example because `integrity-events.jsonl.1` was a directory or the
  folder was not writable, each run added to the file anyway: it grew
  without limit and nothing was printed.
- The file now stops at 2 MiB in that case. The run that would take it past
  2 MiB empties it and writes its own result as the first event, so the
  oldest events are dropped and the newest one is always kept. The events
  that were in the file are not kept elsewhere.
- The first time the move fails, a command prints one line on stderr:
  `INTEGRITY EVENT LOG ROTATION FAILED (<error code>): <log> was not rotated
  to <log>.1; its oldest events are dropped once it reaches 2097152 bytes`.
  It prints it once per run, and the command's result and exit code do not
  change. Fixing what blocks the move (removing the directory at
  `integrity-events.jsonl.1`, or making the folder writable) ends the
  message and restores the normal rotation.
