---
type: fixed
issue: 918
---
#### SOUL-TIER-MISMATCH is raised for a tier marker written inside another marker (#918)

- `scan-soul` compares a declared tier with the tier the governance file's own words suggest. That tier is now read with no `soul:tier` marker honoured, so a SOUL.md whose marker is written inside another marker gets the same `SOUL-TIER-MISMATCH` (high) as the plain marker: same tiers, same hidden domains and controls, same score clamp and `--ci` exit code.
- `scan-soul --json` now names the finding: `tierMismatch` carries `id` (`SOUL-TIER-MISMATCH`) and `severity` (`HIGH`) beside the fields it already had.
