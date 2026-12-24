---
type: fixed
---
#### The NEMO-007 fix lists PATH, HOME and TMPDIR

- The fix `secure` and `explain` print for NEMO-007 was an `env` object with
  only `PATH` and `NODE_ENV`, which left a child process without `HOME` and
  `TMPDIR`. It is now
  `env: { PATH: process.env.PATH, HOME: process.env.HOME, TMPDIR: process.env.TMPDIR }`.
  The spawns NEMO-007 reports, and their severity, are unchanged.
