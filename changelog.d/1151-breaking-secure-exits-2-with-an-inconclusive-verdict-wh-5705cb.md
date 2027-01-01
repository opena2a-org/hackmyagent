---
type: fixed
issue: 1151
breaking: true
---
#### Breaking: `secure` exits 2 with an Inconclusive verdict when its checks read no file of the target (#1151)

- `secure` on a directory its checks read no file in, such as an empty one,
  printed `0 files read by static checks`, `Verdict  Usable with caveats.` and
  98/100, and exited 0. It now prints `Verdict  Inconclusive: no check read a
  file the target holds, so this run reaches no verdict.`, says so on stderr
  with a next step, and exits 2. `--json` carries `verdict: null`,
  `exitCode: 2` and `coverage.noFileRead: true`. The findings are still listed.
- `secure --fix` on an empty directory created a `.gitignore`, read it back and
  exited 0 at 100/100. A file `--fix` created in the same run no longer counts
  as read, so that run exits 2 too.
- `--fail-below` does not lower the exit code below 2, and nothing is sent to
  the Registry, as for every run that exits 2.
- A critical or high finding keeps its verdict and exit 1. A run in which a
  static check or the semantic layer read a file is unchanged.
- When every file of the target was unreadable, `secure` already exited 2. Its
  Verdict line now ends in the same `Inconclusive` sentence, and `verdict` is
  `null` in the `--json` of `secure` and `check`.
