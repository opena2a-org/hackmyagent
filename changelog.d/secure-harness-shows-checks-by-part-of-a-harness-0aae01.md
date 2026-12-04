---
type: added
---
#### `secure --harness` shows the static checks by the part of an agent harness they read

- `hackmyagent secure --harness` prints one more block after the usual
  output: for each of seven parts of an agent harness (permissions and tool
  boundaries, instructions and context files, secrets and credentials,
  extensions, memory and sessions, network and outside calls, the record),
  the static checks declared, how many ran on the project, and the findings
  by severity. A part none of whose checks ran reads `not examined`, with the
  reason the scan recorded. With `--json` the same view is the `harness`
  field. The flag is refused with `-b` and with `--format` sarif, html, asff
  and asp. Without the flag the output is unchanged. Which checks sit in
  which part: docs/harness-view.md.
