---
type: fixed
issue: 587
breaking: true
---
#### Breaking: `secure` reads extensionless shell scripts for SHELL-EXFIL-001 (#587)

- SHELL-EXFIL-001 (credential file exfiltration in shell script) now also
  reads files with no extension whose first line names a shell, such as
  `#!/bin/sh`, `#!/bin/bash` or `#!/usr/bin/env bash`. A script like
  `bin/deploy` that uploads `~/.aws/credentials` with curl or wget is reported
  as a critical finding, with its file and line, the same as `deploy.sh`.
  A tree holding such a script now makes `secure` exit non-zero.
- Each extensionless file costs a 2-byte probe, shared with the skill-bundle
  walk. At most 200 extensionless files are probed per scan; when more exist,
  the scan reports the cap and how many files were not opened, and the
  credentials category is shown as truncated.
