---
type: fixed
---
#### GIT-002 names `git rm --cached` when `.gitignore` already holds every pattern

- GIT-002 (Incomplete .gitignore) fires in two cases: a pattern is missing
  from `.gitignore`, or a key or secrets file would be committed although
  every pattern is there, because git already tracks the file or a
  `.gitignore` rule re-includes it. In the second case `hackmyagent secure`
  reported the record as `"fixable": true` with the fix
  `hackmyagent secure --fix`, a command that adds missing patterns and had
  none to add.
- With no pattern missing, the record is now `"fixable": false` and its fix
  is `git rm --cached <file>`, one command for each file, joined with `&&`.
  Its guidance names the same command for each file and, for a file that is
  meant to be tracked, the `.hmaignore` line `<file>:GIT-002 # <reason>`. A
  file name with a space or a shell character is quoted in the command. A
  dry run of `secure --fix` no longer lists the record as a change it would
  make.
- With a pattern missing, the record is as before: `"fixable": true`, fix
  `hackmyagent secure --fix`. The severity, file and message of GIT-002 are
  unchanged in both cases.
