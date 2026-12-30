---
type: fixed
issue: 548
---
#### AGENT-CRED-001 reads system-prompt source files under .mjs, .cjs, .tsx and .jsx (#548)

- `secure` checked the source files named `system-prompt` and `systemprompt`
  for credential-protection instructions under `.ts` and `.js` only. The same
  two names are now read under `.mjs`, `.cjs`, `.tsx` and `.jsx` as well, at
  the same depth and with the same case-insensitive match. AGENT-CRED-001
  reads at most 20 prompt files per scan: the files with the four added
  extensions are queued after every file the check already read, so a tree
  keeps each finding it had, and the files past the limit are counted in the
  coverage note the limit already prints.
