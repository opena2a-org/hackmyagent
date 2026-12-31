---
type: fixed
---
- `scan-soul` on a directory that does not exist, and `red-team` on a path
  that does not exist, now print `NOT MEASURED — <path> does not exist, so
  nothing was scanned.` and exit 2, as `secure`, `check`, `detect` and
  `scan-text` do. Both exited 1 before, the code that otherwise means a
  finding.
