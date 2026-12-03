---
type: fixed
issue: 1111
---
#### `detect` names the protect command the way `secure` does (#1111)

- On an install of hackmyagent alone, `secure` printed `npx opena2a-cli protect <dir>`, while `detect` printed `opena2a protect <dir>` on its Fix line, after `Contains hardcoded credentials` in its list of AI config files, and as the `Protect credentials:` next step. `detect` now prints `npx opena2a-cli protect` in all three places, and `npx opena2a-cli mcp audit` for the `Audit MCP servers:` step. When hackmyagent runs inside `opena2a`, both commands print `opena2a protect <dir>`. The `remediation` field of `detect --json` is unchanged: `opena2a protect <dir>`.
