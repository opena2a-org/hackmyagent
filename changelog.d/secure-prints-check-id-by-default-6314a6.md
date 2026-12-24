---
type: changed
---
- `secure` and `check` print each finding's check ID in the default report,
  as a dim `Check: <ID>` line that closes the finding's block, under the fix.
  Before, the line was printed with `--verbose` only, so the default report
  could not be searched for the ID that `explain <ID>`, `--ignore <ID>` and
  `--json` use. The findings grouped under `Top Issues` carry the line too.
  The `Category:` line and the passed checks are still printed with
  `--verbose` only.
