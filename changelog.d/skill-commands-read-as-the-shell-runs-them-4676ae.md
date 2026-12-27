---
type: added
---
- `secure` reads the commands of a skill file a second time, each as the
  shell would run it: quotes removed, lines joined at a trailing backslash,
  `$IFS` and the variables the file sets expanded. A SKILL-002, SKILL-006,
  SKILL-007 or SKILL-008 match on such a command is reported as a finding of
  that rule, at that rule's severity, on the first line the command is
  written on, with `(reassembled command)` after its name and the command
  under `details.canonicalRead` in `--json`. So `cu""rl -s https://…` and a
  `curl` split over two lines are reported as SKILL-002. Findings made from
  the source text are reported as before, at the same severity and line.
