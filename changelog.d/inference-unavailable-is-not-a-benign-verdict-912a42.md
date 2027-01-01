---
type: fixed
---
#### A scan that nothing classified reports inference as unavailable, not a benign verdict

- On a machine with no classifier model and no network, the model download
  fails and the classifier has no tokenizer to score with. Its answer for a
  file it did not read was `benign` at 0.5 confidence, and
  `SemanticCompiler.compile` passed that on as the classifier's verdict:
  `nanomindUsed: true` and the classifier's version in `ast.modelVersion`,
  while stderr said that neither the classifier nor vocabulary scoring ran.
  `TMEClassifier.classify` and `classifyAsync` now answer
  `{ inferenceUnavailable: true }` for it, with no intent class and no
  confidence. A library caller of either method must handle that answer
  before it reads `intentClass` or `confidence`: they are absent from it.
  The compile result carries `inferenceUnavailable: true`,
  `nanomindUsed: false`, `heuristic-v1` in `ast.modelVersion` and a warning
  that the intent of the artifact was not classified; a result served from the
  compiler's cache carries the same. `ast.intentClassification` and
  `ast.intentConfidence` keep the values every artifact starts on, which the
  checks read, so the findings, severities, score, verdict and exit code of
  `secure` and `check` are unchanged.
- `secure` and `check` no longer report that starting value as a reading. For
  a file nothing classified, the `Artifacts` line reads `unknown` where it
  read `benign`, `--verbose` lists no raw classifier label for it, and no
  classification is queued for the opt-in classification telemetry. A
  `suspicious` or `malicious` that a rule of the scan set on such a file is
  shown as before. When no file of the scan was classified, `check --json`
  on a local path carries `nanomindUsed: false` where it carried `true`; no
  other document carries that key. For every target of `check --json`, and
  for `secure --json`, `modelRuleDisagreement` counts no `benign` reading
  and carries `modelVersion: null` where it carried `heuristic-v1`.
- The stderr line for a failed model download now ends with what a machine
  with no network does: the next scan tries the download again, and a folder
  that holds `tokenizer.json`, `nanomind-tme.onnx` and
  `nanomind-tme.onnx.data`, named in `NANOMIND_MODEL_DIR`, is read with no
  request. When no tokenizer is cached the line also says what the scan
  prints for a file nothing classified: `unknown` on the `Artifacts` line,
  and, when no file was classified, `nanomindUsed: false` in `check --json`
  on a local path and `modelRuleDisagreement.modelVersion: null` for every
  target and for `secure --json`. `docs/commands.md` says the same, and the
  `modelVersion` row of `docs/use-cases/ci-pipeline.md` names the `null`.
