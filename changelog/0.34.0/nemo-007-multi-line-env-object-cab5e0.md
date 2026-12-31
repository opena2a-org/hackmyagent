---
type: fixed
---
#### NEMO-007 reports a process.env spread on a later line of a multi-line env object

- `secure` reports NEMO-007 at high for a JavaScript or TypeScript file whose
  `env: { }` object spans several lines and spreads `...process.env` on a line
  after the one that opens it, as it does for the one-line form. The finding
  is placed on the line of the spread.
