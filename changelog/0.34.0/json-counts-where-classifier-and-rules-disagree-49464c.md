---
type: added
---
#### `secure --json` and `check --json` count where the classifier and the rules disagree

- A scan worked out three things about its intent classifier and kept none of
  them in its own output: the verdict downgrades the semantic layer granted,
  the ones it refused because a rule finding sat underneath, and the labels it
  withheld from the `Artifacts` line because the classifier and the rules read
  the artifact differently (those were printed under `--verbose` only).
  `secure --json` and `check --json` now carry a `modelRuleDisagreement`
  block in every document written after a scan, on stdout or in the
  `--output` file: the plain `secure` report, the `secure -b oasb-1` and
  `secure -b oasb-2` benchmark reports, and `check` of a local path, an
  npm package, a PyPI package, a GitHub repository or a URL. It has five
  fields:
  `benignContradictedByRules` (artifacts read `benign` with a HIGH or CRITICAL
  finding on them), `concerningWithoutRuleFinding` (artifacts read `malicious`
  or `suspicious` with none), `downgradesGranted`, `downgradesRefused` and
  `modelVersion`. The two label counts are taken once, against every failing
  HIGH or CRITICAL finding the scan holds when the classifier and the rules
  have both read the tree, so under `secure --range` or `--staged` a finding
  the base already had still counts as a rule finding. The block holds counts
  and a version, no path and no file content. The score, the verdict and the exit code do not read it, and
  nothing that is sent carries it: the registry payloads, the contribution
  event and usage telemetry are unchanged. The block is described in
  `docs/use-cases/ci-pipeline.md`.
