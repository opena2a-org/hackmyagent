---
type: fixed
issue: 1116
breaking: true
---
#### MCP-009 and TOOL-003 read the words of a camelCase server name (#1116)

- `secure` matched the words MCP-009 and TOOL-003 look for (such as `shell`,
  `exec` and `run_command`) after splitting an MCP server's name at
  punctuation only. The name is now also split at camelCase and letter-digit
  boundaries, so servers named `myShell`, `pyExec`, `runCommand` or `shell2`
  are reported. Every name reported before is still reported, and
  `filesystem` is still not read as `system`; `fileSystem` is read as two
  words, as `file-system` already was.
- Measured on an MCP project with servers `myShell` and `pyExec`: 69/100
  before, 58/100 now. With one server `myShell` that lists its
  `allowedTools`: exit 0 at 78/100 before, exit 1 at 64/100 now. The exit code
  can change for a config with such a name, so the entry is marked breaking.
