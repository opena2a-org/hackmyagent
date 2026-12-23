---
type: changed
issue: 1111
breaking: true
---
#### Breaking: `check <dir> --json` carries `findings` as a list, with `verdict` and `exitCode`, as `secure --json` does (#1111)

- `check <dir> --json` carried `findings` as a number, the count of the
  findings that count against the score, and the list itself under
  `details`. `findings` is now that list, the same one `secure --json`
  carries under `findings` for the same tree.
- Added at the top level, with the meaning they have on `secure --json`:
  `verdict` (`pass`, `warn`, `fail`, or `null` on a run that exits 2 with
  nothing counted), `exitCode` (the code the command exits with) and
  `counts` (critical, high, medium and low, suppressed findings included).
- `details` is kept and holds the same list as `findings`. `critical`,
  `high` and `risk` are unchanged. A script that read the old number reads
  the sum of `counts` instead.
