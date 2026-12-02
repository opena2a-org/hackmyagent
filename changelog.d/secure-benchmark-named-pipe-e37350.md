---
type: fixed
---
#### `secure` and `secure --benchmark` finish on a tree that holds a named pipe

- A FIFO at a name a check reads (`.env`, `CLAUDE.md`, `.claude/settings.json`, a governance file, a `.ts` file under `src/`) kept `secure` and `secure --benchmark oasb-1` waiting forever for a writer, so no verdict and no benchmark rating was printed.
- Files of the scanned tree are now opened without waiting for a writer. A regular file is read exactly as before. A FIFO with no writer reads as empty, and the bytes a writer left in it are read. A FIFO whose writer has nothing ready yet is counted in `coverage.unreadableInputs` and named as an input the scan could not read, as any other unreadable file is.
