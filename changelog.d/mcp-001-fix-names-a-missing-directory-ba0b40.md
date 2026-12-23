---
type: fixed
---
- `secure --fix` now says when the directory it scopes an MCP server to does
  not exist. The MCP-001 fix changes a filesystem path of `/` to `./data`, and
  in a project without a `data` directory the server could not start on the
  fixed config while the report showed only a confirmed fix. The line under the
  fixed finding, and `fixMessage` in `--json`, now name the new path, ask you to
  create the directory or choose another when it is missing, and state that
  server startup was not checked.
