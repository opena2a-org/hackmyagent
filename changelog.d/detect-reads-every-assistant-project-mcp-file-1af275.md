---
type: changed
---
#### `detect` lists the MCP servers in the project files of Cursor and VS Code

- `detect` now lists the MCP servers a project declares in `.cursor/mcp.json` and `.vscode/mcp.json`, beside the root files it already read. Which folders count as agent projects is unchanged, so a workspace root that holds one of these files still lists every project below it, with the same exit code. `secure` already read both files, so the two commands now name the same servers for the same project. `detect` also lists `.clinerules` among a project's AI config files, under Cline.
- `detect` reads these two files inside the scanned folder only. When `.cursor/mcp.json` or `.vscode/mcp.json`, or the folder it sits in, is a link that resolves outside the scanned folder, the report names the link under `withheldLinks` in `--json` and in the "not read" lines of the text report, as it does for an AI config file.
- `detect` lists the servers under every server-map key a file carries (`mcpServers` and `servers`), as `secure` does. A file with an empty map under one key and servers under the other now has its servers listed.
- The paths, keys and process names of each assistant now come from one table that `detect`, `secure` and `init-mcp` share. `init-mcp` writes the same files as before.
