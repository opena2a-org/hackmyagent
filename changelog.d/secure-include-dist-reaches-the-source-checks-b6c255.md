---
type: fixed
breaking: true
---
#### secure --include-dist reaches LOG-002 and the other source checks, and the directories they leave out are named

- `secure --include-dist` walked `dist/` with the other static checks, but the
  27 source checks (LOG-002 and the 26 from AUTH-003 to AUDIT-004) still left
  out every file under `dist/` and `build/`. They now read both with the flag.
  A package that logs a password in `dist/index.js` fails LOG-002 at high and
  the command exits 1, where it exited 0.
- The same checks now read a file below the top level that is named exactly
  `.js` or `.ts`.
- `coverage.skippedDirectories` in `--json`, and the text report, now also
  name each `build/` and hidden directory the source checks did not read that
  holds `.ts` or `.js` files. These records carry a `reason`, `build output`
  or `hidden directory`; a `dist/` record is unchanged.
- A source check that is not applicable said there were no `.ts` or `.js`
  files in the scanned tree even when they sat under a directory it does not
  read. Its reason now names that directory.
- The help text of `--include-dist` states what the source checks leave out
  with or without it.
