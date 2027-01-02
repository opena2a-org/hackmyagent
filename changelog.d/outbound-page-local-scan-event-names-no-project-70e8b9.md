---
type: fixed
---
#### The page on what leaves the machine says a shared local scan names no project

- `docs/what-leaves-your-machine.md` described the contribution event of
  `secure`, `scan-soul` and `detect` (row R4) as it was sent before: with a
  `package` holding the project name, version and ecosystem, and for
  `secure <file>` the name of a temporary folder. The event holds `type`,
  `tool`, `toolVersion`, `timestamp` and `scanSummary`, and no name: not the
  project's, not the scanned folder's, not a file's. The page now says so, and
  says that the project name rule is for the rows among R7 to R13 that send
  one.
- The page no longer describes a send at ten queued events or a heartbeat
  event, which the tool does not have. It says what a contributing run does:
  with the contribution setting on, the event is queued and sent in the same
  run after `GET <Registry>/health`, with any event an earlier failed send
  left, and a failed send is tried again after 5 minutes, 1 hour, 8 hours and
  then daily.
- The page says what `--contribute` does when the contribution setting is not
  on: one request with that run's event alone, no health request, nothing
  written to the queue, no `contributor-salt` file read or made, and no retry.
  `contributorToken` is then a fixed word, the same for everyone; with the
  setting on it is the hash made on this machine, as before.
- The sender table has a row for `buildLocalScanEvent`, which builds the event
  of a local scan, and the row of `buildScanEvent` says what it is: the event
  of a package the tool downloaded or found installed, called by no command
  and exported for programs that use this package as a library.
- Nothing a scan sends has changed. Verified by tests in
  `__tests__/docs/outbound-page.test.ts`, which build the event of each of the
  three commands and hold the R4 row to the keys of each.
