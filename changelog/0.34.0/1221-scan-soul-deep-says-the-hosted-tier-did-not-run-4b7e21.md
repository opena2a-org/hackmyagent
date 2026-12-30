---
type: fixed
issue: 1221
---
#### `scan-soul --deep` says on the score line when the hosted tier did not run (#1221)

- Without ANTHROPIC_API_KEY, `scan-soul --deep` ran only the local tier and
  printed its score as if the whole deep pass had run. The `Governance` score
  line now ends with `(hosted tier did not run -- ANTHROPIC_API_KEY not set;
  N controls kept the static verdict)`. It names
  `file over the redaction size limit` instead when the governance file is
  too large to send. `--json` carries the same as `deepHostedTierNotRun`
  (`reason` is `no-api-key` or `over-size-limit`, `controls` is N). The score,
  the controls, the findings and the exit code are unchanged.
