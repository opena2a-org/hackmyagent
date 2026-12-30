---
type: added
---
#### Findings carry the technique ids of the agent threat matrix

- A finding named its check and its attack family, and no technique of the
  agent threat matrix, so a system reading scan results could not count them
  by technique. Each finding in `secure --json` now carries `techniqueIds`:
  the ids the matrix's own mapping gives the finding's check, the primary id
  first, for example `["T-9006"]` on `DEP-001`, or an empty list for a check
  the mapping has not given a technique.
- `--format sarif` writes the same list as `techniqueIds` in each rule's
  `properties`, beside `security-severity` and `tags`. `--format asff` writes
  it to `ProductFields` as `opena2a/techniqueIds`, the ids joined by commas,
  and leaves the key out for a check with no technique. `check-metadata
  --json` carries `techniqueIds` on every check.
- `secure --json` carries a top-level `techniqueMap` object that names the
  mapping the ids came from: the matrix version, the repository and commit
  the mapping file was copied at, and the file's sha256. The mapping is part
  of the build: a scan reads no file and makes no request for it.
- Scores, verdicts, exit codes, severities, `attackClass` and what `--publish`
  and a contribution send are as before, and every key a document already
  had keeps its place and value.
