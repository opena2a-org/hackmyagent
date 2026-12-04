---
type: fixed
issue: 886
---
#### Simulation probe ids no longer share an id with a check (#886)

- The `secure --deep` simulation named eight of its probes with ids that are
  also check ids: CRED-001..003 (static credential checks), HEARTBEAT-001..002
  (heartbeat checks) and PERSIST-001..003. A flagged probe on the advisory
  `[INFO]` line or in `flaggedProbes` of the `--json` simulation report read
  as that check. All 20 probes now carry a `SIM-` prefix, for example
  `SIM-CRED-001` and `SIM-EXFIL-001`, and no probe id is a check id.
- PERSIST-001..003 were counted as checks only because the probes carried
  them. They are now listed under `notCounted` in `check-metadata` with
  PERSIST-004..010, so the published counts are 303 checks across 81
  categories, 258 of them static across 66 categories (were 306, 82, 261, 67).
