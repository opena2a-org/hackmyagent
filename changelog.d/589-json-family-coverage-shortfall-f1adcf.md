---
type: fixed
issue: 589
---
#### `--json` gives each partial analyzer-family class its shortfall in words (#589)

- `check <path> --json` and `secure --json` list, under
  `coverage.semanticFamilyCoverage.partial`, the analyzer families that
  examined each class of artifact. Each entry now also carries a `shortfall`
  sentence in the words of the Surfaces line of the text report: how many of
  the seven families examined the artifacts, the names of the others, and
  any check a route ran on its own. Where `credentials` is in
  `familiesExamined`, the sentence adds that this is the semantic credential
  analysis, and that the static credential checks report their coverage
  separately. The other fields of the entry are unchanged.
