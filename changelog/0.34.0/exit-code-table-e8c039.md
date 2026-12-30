---
type: fixed
issue: 976
---
#### The exit code table lists every meaning of each code (#976)

- `docs/commands.md` gave exit 3 as QUARANTINE only. It now also lists the
  broker denial of `trust --grant`, with the message that tells the two apart,
  and the codes 4, 5 and 6 that `trust --grant` ends with.
- A new table lists what else exit 1 means, command by command, and the exit 2
  table has rows for `trust --grant` and `backups`. No exit code changed.
