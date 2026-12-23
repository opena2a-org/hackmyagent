---
type: fixed
---
- `scan-text --json` on a file that does not exist or cannot be read now writes a JSON document to stdout with `measured: false` and the reason under `coverage`, and no `findings` key. Before, stdout was empty. The exit code is still 2.
