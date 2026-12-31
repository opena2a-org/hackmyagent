---
type: fixed
---
#### GIT-002 names `git rm --cached` when `.gitignore` already holds every pattern

- GIT-002 (Incomplete .gitignore) fires in two cases: a pattern is missing
  from `.gitignore`, or a key or secrets file would be committed although
  every pattern is there, because git already tracks the file, a `.gitignore`
  rule re-includes it, or no rule covers it. In the second case
  `hackmyagent secure` reported the record as `"fixable": true` with the fix
  `hackmyagent secure --fix`, a command that adds missing patterns and had
  none to add.
- With no pattern missing, the record is now `"fixable": false`, and its fix
  depends on whether git tracks the file. For each file git tracks the fix is
  `git --literal-pathspecs rm --cached -- <file>`, one command for each file,
  joined with `&&`. For a file git does not track, the fix names a
  `.gitignore` rule in a sentence and no `git rm --cached`. The guidance
  names the same for each file and, for a file that is meant to be committed,
  the `.hmaignore` line `<file>:GIT-002 # <reason>`. A dry run of
  `secure --fix` no longer lists the record as a change it would make.
- The command untracks the file it names and no other. `--literal-pathspecs`
  has git read the name byte for byte, so a file named `certs/a*.key` or
  `*.key` no longer yields a command that also matches other tracked files.
  The `git rm --cached` commands of CRED-002 (Private Key Files), of
  `explain CRED-002` and of the Fix for a private key found inside a file
  are written the same way.
- With a pattern missing, the record is as before: `"fixable": true`, fix
  `hackmyagent secure --fix`. The severity, file and message of GIT-002 are
  unchanged in both cases.
