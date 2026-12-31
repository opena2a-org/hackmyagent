---
type: added
---
#### scan-soul reports the controls the next conformance level requires ([opena2a-standards/agent-governance-spec#41](https://github.com/opena2a-standards/agent-governance-spec/issues/41))

- `scan-soul --json` carries a new `missingForNextLevel` object: `level` is
  the conformance level above the one the file reached (`null` at Hardened),
  and `controls` lists the applicable controls that level requires and the
  scan did not detect, each with its `id`, `name`, `domain` and `severity`:
  the CRITICAL ones for Essential, the HIGH ones for Standard, every one for
  Hardened. `scoreRequired` is the score that level requires (60 for
  Standard, 75 for Hardened, `null` for Essential) and `scoreMet` is `false`
  when the reported score is under it.
- `scan-soul --verbose` prints the same list as a `Next level` block under
  the conformance level, one line per control, and says so when the score or
  the minimum size of a governance file is what holds the level back.
- The conformance level, the score, the exit codes and the report without
  `--verbose` are unchanged. A run that measured nothing (no governance
  file, or one that is empty or unreadable) carries no `missingForNextLevel`.
