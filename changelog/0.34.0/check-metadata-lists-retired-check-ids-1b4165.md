---
type: added
---
#### `check-metadata --json` lists retired check IDs

- `check-metadata --json` has a new `retired` list: each check ID that a
  published release carried and the inventory no longer holds, with the
  release that removed it (`removedIn`) and the IDs that stand in for it
  (`replacedBy`). It starts with `CODEINJ-001`, `ENVLEAK-001` and
  `TMPPATH-001`, removed in 0.34.0, with `NEMO-005`, `NEMO-007` and
  `NEMO-006`. A retired ID is not given to another check.
- Findings, scores and check counts do not change, and the other fields of
  `check-metadata --json` are as before.
