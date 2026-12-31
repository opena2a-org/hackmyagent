---
type: fixed
---
- `scan` graded a host by its score alone, so a host with two CRITICAL
  exposures printed `Score: 72/100 (moderate)` above both findings while the
  run exited 1. A critical or high finding now caps the score at 69, the cap
  `secure` applies, so the grade reads `improving` or lower whenever the run
  exits 1. The Score line says when the cap lowered it, as in
  `Score: 69/100 (improving)  (capped from 72 to 69: 2 critical findings)`,
  and `scan --json` carries the uncapped value as `rawScore` with
  `scoreClamped: true`.
