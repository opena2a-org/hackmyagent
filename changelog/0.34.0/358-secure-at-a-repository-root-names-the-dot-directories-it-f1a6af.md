---
type: fixed
issue: 358
---
#### secure at a repository root names the dot-directories it did not fully analyze (#358)

- `secure` at a repository root printed `No security issues found` over a tree
  with a `.github/`, while `secure <root>/.github` analyzed the files there
  and could report a finding. The root report now prints a
  `Not fully analyzed` line for each such dot-directory, with its file count,
  and the command that scans it on its own.
- With no findings, the headline reads
  `No security issues found, .github/ not fully analyzed`, or gives the number
  of directories when there are several, and the `Verdict` line says the result
  is not a clean bill of health for the whole target. `--format html` names
  the directories too, and `check <dir>` prints the same lines as `secure`.
- `--json` lists them under `coverage.skippedDotDirectories`, each with its
  path and file count. The key is absent when there is none. The score, the
  exit code and the files scanned are unchanged.
