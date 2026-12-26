---
type: added
---
- `hackmyagent verdict <checkId> <real|noise> --report <file>` records your own
  verdict on a finding. It takes one finding from a JSON report (as
  `secure --json` writes it) and appends one row to
  `~/.opena2a/hma-finding-verdicts.jsonl` (or `$OPENA2A_HOME`), a file created
  readable by you only: check ID, severity, a SHA-256 of the file the finding
  names, the classifier's class and confidence when the report carries them,
  the verdict, the tool version and the time. The row holds no content of the
  file and no path. Nothing is sent: the command makes no request and posts no
  usage event. A verdict changes nothing a scan reports. `--directory` names
  the directory the report was made from, `--file` and `--line` pick one
  finding where a check ID is on several, and `--no-hash` records a verdict
  on a finding whose file is not there to read.
