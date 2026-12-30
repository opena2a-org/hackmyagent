---
type: fixed
---
#### SOUL-TIER-MISMATCH names package.json when the tier came from it

- When the higher tier comes from the target's package.json and not from the governance file's text, scan-soul now says so in the verdict line, the SOUL-TIER-MISMATCH block and the `--ci` line ("package.json suggests tier=…"). The JSON result carries the source as `tierMismatch.inferredFrom` (`body` or `package.json`). The finding, its severity and the score clamp are unchanged.
