---
type: added
---
#### A finding that took in another check's finding of the same issue names that check

- When a semantic check and a static check find the same issue in a file,
  `secure` and `check` show it once, under the static check. That finding now
  names the semantic check and says how many of its findings it took in. The
  text report adds it to the finding's `Check:` line, such as
  `Check: SKILL-006 · also reported by AST-EXFIL-001 (1 finding)`. `--json`
  carries it as `alsoReportedBy`, a list of `checkId` and `count`.
  `--format sarif` writes the same list in the result's `properties`,
  `--format html` writes the words beside the check id, and `--format asff`
  writes `opena2a/alsoReportedBy` in `ProductFields`, each as `ID:count`,
  joined by commas. A failing record of a benchmark control carries the list
  too. A finding that took nothing in is written as before and has no such
  field. Which findings are shown, their severities, the counts, the score,
  the verdict and the exit code are unchanged.
