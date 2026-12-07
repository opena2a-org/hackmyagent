---
type: fixed
---
#### `fix-all` reads credentials in `.mcp.json` as it reads them in `mcp.json`

- The credential plugin behind `hackmyagent fix-all` now reads `.mcp.json`, the
  project-scope MCP config, at the root of the scanned directory, and reports a
  hardcoded credential there as CRED-001, as it does for `mcp.json`. Its fix
  rewrites that file the same way.
- The credential plugin and the NanoMind file discovery take the root MCP
  config names from the same list the deterministic MCP checks read, so both
  spellings are named in every place.
