---
type: fixed
---
- `check <path> --json` and `secure --json` no longer list `credentials` in
  a `coverage.semanticFamilyCoverage.partial` entry with nothing beside it.
  Each entry now carries a `shortfall` sentence in the same words as the
  analyzer-family line: how many of the seven families examined the
  artifacts and which did not run. Where `credentials` is listed, the
  sentence also says that this is the semantic credential family only. The
  scan's credential coverage comes from the static credential checks and is
  reported separately.
