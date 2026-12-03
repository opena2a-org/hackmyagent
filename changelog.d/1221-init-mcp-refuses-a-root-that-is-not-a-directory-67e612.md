---
type: fixed
issue: 1221
---
#### `init-mcp` refuses a `--root` that is not a directory (#1221)

- `init-mcp --root <dir>` with a directory that does not exist, a file, or a
  directory that cannot be read wrote that root into the client config at
  exit 0, and `mcp-serve` then refused it when the client started it. It now
  ends before writing anything, at exit 2, with the same `NOT MEASURED` line
  and `Verify: ls -ld` line as a project directory given as the positional
  argument.
