---
type: fixed
issue: 1151
breaking: true
---
#### Breaking: `secure` gives no verdict when it read no file (#1151)

- A `secure` scan that read no file (for example an empty directory, or a
  path that holds none of the project files) printed a band sentence such as
  `Usable with caveats` and exited 0, with and without `--ci`.
- Such a run now prints `Verdict  Inconclusive. No file was read from <path>,
  so no verdict can be given.` and exits 2 (not measured). In `--json` it
  carries `measured: false` and `verdict: null`; the JSON and SARIF channels
  print the reason on stderr. Nothing is sent to the registry from such a run.
- A counted critical or high still exits 1. A run that read at least one
  file, or whose `--scan-history` pass read a commit, is settled as before.
