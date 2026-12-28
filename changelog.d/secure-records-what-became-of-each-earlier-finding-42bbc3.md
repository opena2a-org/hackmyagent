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
- Two scans are compared only when the same checks ran in both: the same
  `--scan-depth`, `--deep`, `--static-only`, `--include-dist` and detected
  project type, and the same layers (static, structural, semantic, deep)
  run in full. The snapshot records how far each layer ran, read off the
  scan and not off the flags: a `--deep` scan with no key, a failed deep
  call, or a semantic or structural pass that did not run is not compared
  with a scan where that layer ran. A scan that left an input unread,
  reached a cap, or got no answer for a file from the deep layer writes
  neither file and leaves the earlier snapshot in place.
- A finding whose path is now a link that leads out of the directory or
  nowhere, or a pipe, socket or device, is counted as `file_gone`, not
  `gone`.
- A line says `gone` only when none of these holds. Two scans made by two
  versions of the tool are not compared. An earlier finding whose file a
  path entry of the ignore file now covers is recorded as `suppressed` with
  the channel (`hmaignore-path`, or `hmaignore-path-check` for a
  `<path>:<CHECK>` entry), whether or not its cause is still in the file; a
  finding that names several files is then listed under another of them
  and counted as new there. An earlier finding whose file a finding of the
  same check still names, listed under another file, is recorded as what
  that finding is: `still_there`, `suppressed` or `fixed_by_tool`. When
  `--fix` wrote for a check and the scan after it still reports the check,
  an earlier finding of that check no longer listed at its place is
  `fixed_by_tool`.
- A finding that `--fix` fixed is recorded as `fixed_by_tool` once and is
  not counted as `gone` by a later scan. This holds too when the same run
  sets its check id aside with `--ignore` or a check id rule of the ignore
  file: the line says `fixed_by_tool`, with no channel. A scan of a single
  file, with `-b`, `--range` or `--staged` writes neither file.
- Neither file is sent anywhere or read by any code that sends. No finding,
  score or exit code changes. `--no-outcomes` or `HMA_OUTCOMES=off` writes
  and reads neither file; `secure --help` says where they are.
