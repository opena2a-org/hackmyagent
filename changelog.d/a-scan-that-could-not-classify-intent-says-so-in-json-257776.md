---
type: fixed
breaking: true
---
#### A scan that could not classify intent says so in JSON, instead of `benign` at 0.5

- With no network and an empty model cache, `check <dir> --json` wrote
  `nanomindUsed: true` and a finding's `nanomindIntent` could read `benign`
  at confidence 0.5, although stderr said that neither the classifier nor
  vocabulary scoring ran. `nanomindUsed` is now `true` only when NanoMind
  inference answered for at least one file, and a finding carries no
  `nanomindIntent` when nothing classified its file. Findings are unchanged.
- `check <dir> --json` and `secure --json` carry a new
  `coverage.intentInference`: `status` is `used`, `unavailable` or
  `not-used`, `unclassifiedArtifacts` counts the files nothing classified,
  and `detail` says how to classify without a network.
- For library users: `ast.intentClassification` can be `unknown`, and then
  `ast.intentConfidence` is absent and `inferenceUnavailable` is `true` on
  the compilation result. `TMEClassifier.classify()` and `classifyAsync()`
  answer `intentClass: "unknown"` with `unavailable: true` and no
  `confidence` when they have nothing to score with.
- `docs/commands.md` lists what an offline scan reports for a full, partial
  and empty model cache.
