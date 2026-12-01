---
type: changed
---
#### secure flags a curl data body that reads a credential file through command substitution

- SHELL-EXFIL-001 now reports `curl --data "$(cat ~/.aws/credentials)"` (also `-d`, `--data-binary`, `--data-raw`, and the backtick form) sent to a literal URL. A body that reads a non-credential file, such as `--data "$(cat payload.json)"`, is not reported.
