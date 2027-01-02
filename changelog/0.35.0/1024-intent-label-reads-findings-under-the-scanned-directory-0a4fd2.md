---
type: fixed
issue: 1024
---
#### The intent label of a file is read against the findings under the scanned directory (#1024)

- Part of #1024. `check` and `secure` print an intent label for each
  artifact on the `Artifacts` line, and `check --json` writes it as
  `nanomindIntent`: `benign` reads `unknown` when the scan holds a HIGH or
  CRITICAL finding on the same file, and `malicious` or `suspicious` reads
  `unknown` when it holds none. A finding that carries an absolute path was
  matched to an artifact by the end of that path, so a HIGH finding on
  `/other/project/SOUL.md` was read as a finding on the `SOUL.md` of the
  scanned directory and turned its `benign` label into `unknown`. Both
  commands now take the scanned directory once per scan, as an absolute path
  and as its real path where that differs (as typed, and as spelled on disk),
  and read a finding with an absolute path as a finding on an artifact only
  when that path is one of those joined with the artifact's relative path. A
  scan started with a relative directory reads the labels against that
  directory made absolute, and gives the labels of the scan started with the
  absolute path. A scan started
  through a symbolic link reads them against the link and against the
  directory it points to, so a finding that names the file by either path is
  read as a finding on it. The two label counts of `modelRuleDisagreement` in
  `secure --json` and `check --json` follow the labels. A finding with a
  relative path is read as before. The findings, their severities, the
  finding counts, the score, the verdict and the exit code are unchanged.
  Verified on one directory scanned by its absolute path, through a symbolic
  link, by a relative path and by a relative path through the link: `check`
  and `secure` print the same `Artifacts` line, and `check --json` and
  `secure --json` report the same findings, severities, counts, score, verdict
  and exit code, each time. Verified also on a scan started through a
  symbolic link and handed a CRITICAL finding with an absolute path: a
  finding named under the link, or under the directory it points to, is read
  as a finding on the scanned file, and one that names a file of another
  folder is read as a finding on that other file.
