---
type: added
---
#### One page lists every request the tool makes, with the fields each one carries

- `docs/what-leaves-your-machine.md` has a row for each request: the command
  that makes it, the endpoint, whether a run with no flags makes it, the
  switch, the fields sent and what comes back. The README's Telemetry section
  links it. Before, the README described usage telemetry and gave one
  sentence to sharing, and these were in no document: the Registry lookup
  `check` makes by default for a remote target, the contributor token and the
  six-hourly heartbeat sent with contribution events, the classifier
  statistics with a SHA-256 hash of each file read, the file, line and length
  of each hardcoded secret that `secure --publish` sends for a skill or an MCP
  project, and the resend of a `check` share that failed.
- `docs/commands.md` lists what `secure --publish` sends (project name and
  version, score, verdict, each finding's check ID, title, severity, pass
  state and category, counts, a hash of the scanned tree) in place of one
  adjective.
- Nothing that is sent changes. One source file is removed,
  `src/telemetry/nanomind-feedback.ts`: its functions would have posted the
  text of a scanned file, and no command called them.
