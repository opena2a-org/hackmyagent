---
type: fixed
issue: 918
---
#### `scan` says in a CONFIG-EXPOSED or CLAUDE-MD-EXPOSED finding when the baseline comparison did not run (#918)

- `scan` asks each port for a path that cannot exist and compares the answer with each config and CLAUDE.md file it finds. When that request got no answer, the comparison did not run, yet the CONFIG-EXPOSED evidence still read "unlike the answer for a path that does not exist", and the CLAUDE-MD-EXPOSED evidence did not say either way. The evidence of both now ends with "the comparison with the answer for a path that does not exist did not run: that request got no answer" in that case, in the `--verbose` text and in `--json`. The findings and their severities are unchanged, and the evidence is unchanged when the comparison ran.
