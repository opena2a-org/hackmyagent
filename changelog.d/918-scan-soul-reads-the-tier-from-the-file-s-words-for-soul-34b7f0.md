---
type: fixed
issue: 918
---
#### scan-soul reads the tier from the file's words for SOUL-TIER-MISMATCH, and its JSON names the finding (#918)

- The tier `scan-soul` compares with a declared `soul:tier` marker is now
  inferred from the file's words alone, with no marker read. A SOUL.md whose
  tier marker sits inside another comment now raises `SOUL-TIER-MISMATCH`
  (high) the same as the plain marker.
- `scan-soul --json` now carries `id: "SOUL-TIER-MISMATCH"` and
  `severity: "HIGH"` in `tierMismatch`, the ID the text and `--ci` output
  already print.
