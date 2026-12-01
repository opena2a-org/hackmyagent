---
type: fixed
breaking: true
---
#### fix-all keeps a credential finding outstanding in a file it did not change, and names each refused write

- Credential Protection reported one CRED-001 fix whenever any file or `.env.example` was written, and `fix-all` then cleared every CRED-001 finding. With two config files holding keys and the write to one refused by the filesystem, that file's key stayed on disk while "Remaining Issues" left it out, the run printed nothing about the refusal, and it could exit 0. A CRED-001 finding now counts as fixed only in a file the run wrote, and only where the key is gone from its line: a refused or unchanged file, or a `.env` line the fix does not rewrite, keeps its finding in "Remaining Issues" and in the exit code, which is 1 for a critical or high one.
- Each refused write is printed as `FIX-WRITE-FAILED <file> — <reason>`, as `secure --fix` reports one. `--json` lists them under `writeFailures` and adds `remainingFindings`, the findings `remainingIssues` counts.
- `.env.example` is written only when a credential was replaced, and names only the variables of replaced credentials.
- The AI Visibility Protection step no longer runs `secretless-ai init` under `fix-all`: that package writes its own files and names them only after writing, so `fix-all` could not report a refused write in them. Its findings stay listed, with the command to run yourself after committing.
