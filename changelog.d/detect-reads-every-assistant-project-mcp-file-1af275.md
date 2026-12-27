---
type: changed
---
#### `detect` lists the MCP servers in the project files of Cursor and VS Code

- `detect` now lists the MCP servers a project declares in `.cursor/mcp.json` and `.vscode/mcp.json`, beside the root files it already read, and counts a folder that holds one of them as an agent project. `secure` already read both files, so the two commands now name the same servers for the same project. `detect` also lists `.clinerules` among a project's AI config files, under Cline.
- The paths, keys and process names of each assistant now come from one table that `detect`, `secure` and `init-mcp` share. `init-mcp` writes the same files as before.
