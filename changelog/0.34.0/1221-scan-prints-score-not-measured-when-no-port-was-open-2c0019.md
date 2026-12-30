---
type: fixed
issue: 1221
---
#### scan prints "Score: not measured" when no port was open (#1221)

- `scan` of a host that answered but had no open port among those scanned
  printed `Score: -1/100 (N/A)`. Nothing was tested on such a host, and the
  text report now prints `Score: not measured`. The same line is printed when
  the host is unreachable. `--json` still carries `score: -1` and
  `grade: "N/A"`.
