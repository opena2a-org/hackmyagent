---
type: fixed
issue: 886
---
#### Two commands that rotate the integrity event log at the same time keep the rotated log (#886)

- Every command records its startup integrity result in
  `~/.nanomind/integrity-events.jsonl` (or the file named by
  `NANOMIND_EVENT_CHAIN_PATH`) and moves that file to
  `integrity-events.jsonl.1` when it reaches 1 MiB. Commands that run at the
  same time take turns through `integrity-events.jsonl.lock`, but a command
  goes on without it when the lock file cannot be created or another command
  holds it for more than 2 seconds. When two such commands both found the
  file full, the first moved it and started a new file with its one event,
  and the second could then move that new file over
  `integrity-events.jsonl.1`: the rotated log, about 1 MiB of events, was
  replaced by a file holding one event. The same could remove the new file
  when the old one was past 2 MiB, losing the first command's event.
- A command now looks at the file again just before it moves or removes it.
  When it is no longer the file the command read, at the size it read, the
  command leaves it and `integrity-events.jsonl.1` alone, reads the log
  again and adds its event after the one that is there now. Nothing is
  printed and no command's result or exit code changes.
