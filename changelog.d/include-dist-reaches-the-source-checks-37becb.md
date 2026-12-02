---
type: fixed
---
#### secure --include-dist reaches the source checks, and the directories they leave out are named

- `secure --include-dist` walked `dist/` for the other static checks, but the
  27 source checks (LOG-002 through AUDIT-004) still left it out, so on an
  extracted package LOG-002 read as not applicable over a
  `console.log(password)` in `dist/index.js`. With the flag they now read
  `dist/`, and LOG-002 fails on that file.
- `coverage.skippedDirectories` in the `--json` output now also lists each
  `build/` directory the source checks do not read and each hidden directory
  (other than `.git`) the walkers do not enter, with its file count and a
  `reason`. The text report prints each as a `Not walked` line, and offers
  `secure --include-dist` only when a `dist/` was skipped.
- The not-applicable reason of the source checks names the directories they
  leave out, and names `dist/` with `--include-dist` on a run that left it out.
- A file named exactly `.js` or `.ts` below the scanned root is now read by
  the source checks.
