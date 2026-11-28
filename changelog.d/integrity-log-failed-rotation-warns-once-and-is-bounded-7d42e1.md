---
type: fixed
---
- When the NanoMind integrity event log cannot be rotated (for example,
  `integrity-events.jsonl.1` is a directory), hackmyagent now prints one
  stderr line per process naming the log, and the live log stops growing at
  twice its size cap: an event that would take it past that is not written.
  Before, the log kept growing with every run and nothing said why.
