---
type: added
issue: 1071
---
#### `scan-soul` lists what the next conformance level still needs (opena2a-standards/agent-governance-spec#41)

- `scan-soul --json` reported the conformance level a governance file reached
  and not what the next one requires. It now carries `missingForNextLevel`:
  the next `level`, the `controls` it requires that were not detected (id,
  name, domain and severity), and the `minimumScore` it requires (`null` for
  `essential`). The key is `null` at `hardened`. A file under the minimum size
  of section 2.3 of the specification is still reported in
  `insufficientFile`.
- `scan-soul --verbose` prints the same list on a `Next` row under
  `Conformance`, with the score or the file minimum when the scan is under
  it. The level, the score and the exit code are unchanged.
- `secure -b oasb-2 --format json` carries the key inside `govResult`.
