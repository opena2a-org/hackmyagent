---
type: added
issue: 918
---
#### `scan-soul --json` carries the tier qualification of the conformance level (#918)

- When the profile or the agent tier leaves governance domains out of a
  `scan-soul` run, the text report's `Level` line qualifies the level, for
  example `HARDENED (BASIC tier — 6 of 9 domains applicable)`, while
  `--json` carried only `"conformance": "hardened"`. The JSON now also
  carries `conformanceScope`: the same `label` the `Level` line prints, the
  `tier` it is qualified with (null when every domain has a control at the
  tier), `partial` for domains the profile skipped, `qualified`,
  `evaluatedDomains`, `totalDomains`, and the domains named under
  `skippedByProfile` and `notApplicableAtTier`. `conformance` and the exit
  code are unchanged.
