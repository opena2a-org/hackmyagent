---
type: fixed
breaking: true
---
#### scan-soul fails a governance file under the specification's section 2.3 minimum

- A governance file with fewer than 500 content characters or fewer than 3
  distinct headings was scored on its controls like any other file, and could
  exit 0. `scan-soul` now reports "Governance file present but insufficient"
  with the measured characters and headings against the minimums, sets the
  score to 0 (`rawScore` keeps the measured value) and conformance to `none`,
  and exits 1. `--json` carries an `insufficientFile` field and
  `gate.reason: "insufficient-file"`. A file under the minimum that also
  misses a critical control still has each missing control named.
- Content characters leave out whitespace, markdown markup, HTML tags, HTML
  comments (closed or unclosed) and invisible or default-ignorable code
  points; the text inside a code fence counts. Headings are visible ATX
  headings outside code fences and comments with non-empty text, and headings
  that differ only in case or invisible characters count once.
- A file at or above both minimums is scored as before. An empty file still
  exits 2 with `gate.reason: "governance-file-empty"`.
