---
type: added
issue: 587
---
- SHELL-EXFIL-001 (credential file upload in a shell script) now reports a
  remote `curl` or `wget` upload of the PostgreSQL password file (`.pgpass`),
  GnuPG secret key material (`~/.gnupg/private-keys-v1.d/*` and
  `~/.gnupg/secring.gpg`) and the GitHub CLI token store
  (`~/.config/gh/hosts.yml`), at critical, as it already did for
  `~/.aws/credentials` and `~/.aws/config`. The same files found in a scanned
  tree are now also read by CRED-001.
