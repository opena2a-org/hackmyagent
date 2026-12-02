---
type: fixed
issue: 926
---
#### `secure -f sarif` and `-f html` name the file caps a scan hit (#926)

- When a check or the semantic pass stopped at its file cap, `secure --json`
  recorded it in `coverage.truncations` and the terminal coverage line counted
  the category as partial, but the SARIF and HTML reports said nothing, so a
  clean report file over a capped tree read as clean for the whole tree.
- SARIF now carries each cap in `runs[0].properties.truncations`, with the
  layer, the cap, the check prefixes it limits and the reason, in the shape
  `--json` uses. The HTML report adds a Coverage section with a line saying
  coverage is partial and a row for each cap. Reports over a tree that hit no
  cap are unchanged.
