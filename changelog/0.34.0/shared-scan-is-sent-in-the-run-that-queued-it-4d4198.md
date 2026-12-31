---
type: changed
---
#### A shared scan is sent in the run that made it, and the heartbeat event is gone

- With `--contribute` or a stored choice to share, `secure`, `scan-soul` and
  `detect` now send the scan's summary in the same run. It used to wait in
  `~/.opena2a/contribute-queue.json` until ten events were queued, a retry was
  due or the six-hourly heartbeat sent the whole queue. After a failed send,
  later scans still wait there until the next retry is due.
- The heartbeat is removed. It sent a `scan_ping` event with the package name
  `_ping` and the ecosystem `npm`, the tool name, its version, the time and a
  scan summary of zeros with the verdict `pass`, beside the contributor token.
  Nothing replaces it.
- A queued event now records the registry it is meant for, and is sent to that
  registry only. A send removes the events it sent and leaves the events of
  other tools and other registries in the queue. An event queued by an earlier
  version has no registry recorded, so it is not sent.
- A sharing run prints no line about the send. Text output used to print one
  when the tenth event was sent.
