---
type: changed
---
#### scan-soul prints the maturity level beside the conformance level

- The text report printed the conformance level on a row labelled `Level`,
  while `--json` uses `level` for the maturity level. A file at 18/100 with
  both critical controls detected read `Level ESSENTIAL` in text and
  `"level": "initial"` in `--json`. The row is now labelled `Conformance`,
  and the maturity level `--json` reports as `level` is printed beside it in
  the words of the help, with the score it is read from:
  `Conformance ESSENTIAL  ·  Maturity Initial (18/100)`. A script that reads
  the `Level` row reads the `Conformance` row instead.
- A governance file under the length and heading minimum of section 2.3 is
  reported at 0/100; its maturity level is now Not Started, as the help lists
  for a score of 0, where it was the level of the score before the minimum
  applied.
- `scan-soul --help` lists the conformance levels under the maturity levels,
  and names the `--json` key each one is reported in.
