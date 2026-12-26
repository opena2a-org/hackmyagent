---
type: fixed
issue: 920
---
#### AGENT-CRED-001 reads a root prompt file whose name is in another case (#920)

- `secure` matched `SOUL.md`, `CLAUDE.md`, `system-prompt.md` and
  `system-prompt.txt` without regard to case below the scan root, and by
  their exact spelling at the root, so whether a root `soul.md` was read
  depended on the file system, and where it was read it was reported as
  `SOUL.md`. The four names are now matched without regard to case at the
  root as well, on every file system, and the finding names the file as it
  is spelled on disk. AGENT-CRED-001 reads at most 20 prompt files per scan:
  a root file added by this change is queued after every file the check
  already read, so a tree keeps each finding it had, and the files past the
  limit are counted in the coverage note the limit already prints.
