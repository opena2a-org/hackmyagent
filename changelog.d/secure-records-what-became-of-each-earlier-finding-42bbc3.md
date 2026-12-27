---
type: added
---
#### secure records what became of each earlier finding, in two local files

- After `secure` scans a directory it keeps the findings of that scan in the
  project's user store, outside the project
  (`$OPENA2A_HOME/projects/<key>/last-scan-findings.json`, else under
  `~/.opena2a`). For each finding that did not pass it keeps the check id,
  the file, the line, its place among findings of the same check in that
  file, and whether it was suppressed and by which channel. It keeps no
  name, message or description and no text of a scanned file.
- The next `secure` of the same directory appends one line per earlier
  finding to `outcomes.jsonl` in the same folder: `gone`, `fixed_by_tool`,
  `suppressed`, `still_there` or `file_gone`, with the check id, the file,
  the two scan times and the version. A finding with no earlier match is
  counted as new. The text report prints the six counts on one line, and
  `--json` carries them as the optional top-level key `outcomes`. Both
  appear only when an earlier scan was compared.
- Two scans are compared only when they ran the same checks (same
  `--scan-depth`, `--deep`, `--static-only`, `--include-dist` and detected
  project type) and the later one read every input. A finding that `--fix`
  fixed is recorded as `fixed_by_tool` once and is not counted as `gone` by
  a later scan. A scan of a single file, with `-b`, `--range` or `--staged`
  writes neither file.
- Neither file is sent anywhere or read by any code that sends. No finding,
  score or exit code changes. `--no-outcomes` or `HMA_OUTCOMES=off` writes
  and reads neither file; `secure --help` says where they are.
