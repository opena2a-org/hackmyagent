---
type: fixed
issue: 496
---
#### SEM-MCP-008 cites the bootstrap argument when the server key is escaped (#496)

- When an MCP server's key is written with a `\u` escape, `secure` reported
  SEM-MCP-008 (curl|sh bootstrap) with no line. It now shows `<file>:<line>`
  for the argument that runs the bootstrap, with a `Verify:` command, when that
  argument appears exactly once in the file.
- A `Verify:` command is printed from the finding's line when its evidence
  carries text but no line number.
