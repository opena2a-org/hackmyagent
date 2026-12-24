---
type: fixed
issue: 918
breaking: true
---
#### Breaking: SOUL-TIER-MISMATCH is raised for a tier marker written inside another marker (#918)

- `scan-soul` compares a declared tier with the tier the governance file's own words suggest. That tier is now read with no `soul:tier` marker honoured, so a SOUL.md whose marker is written inside another marker gets the same `SOUL-TIER-MISMATCH` (high) as the plain marker: same tiers, same hidden domains and controls, same score clamp and the same exit codes.
- Breaking: for such a file the exit code of five invocations changes. Measured on `harden-soul` output with a section naming an autonomous loop added, which passes every critical control: the score goes from 100 to 74 and the conformance from HARDENED to STANDARD, and `scan-soul --ci`, `scan-soul --json --ci`, `scan-soul --fail-below 80`, `scan-soul --json --fail-below 80` and `secure -b oasb-2 --fail-below 90` (composite score 100 to 87) each exited 0 and now exit 1. `scan-soul --fail-below` and `scan-soul --json --fail-below` change at any threshold between the two scores, and `secure -b oasb-2 --fail-below` at any threshold between the two composite scores. `scan-soul` and `scan-soul --json` without those flags, `secure -b oasb-2` without `--fail-below`, and `detect` exit 0 as before.
- `scan-soul --json` now names the finding: `tierMismatch` carries `id` (`SOUL-TIER-MISMATCH`) and `severity` (`HIGH`) beside the fields it already had.
