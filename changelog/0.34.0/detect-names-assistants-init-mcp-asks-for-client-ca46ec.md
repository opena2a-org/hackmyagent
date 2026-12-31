---
type: changed
breaking: true
---
#### Breaking: `init-mcp` no longer assumes a client, and `detect` names the assistants it looked for

- `init-mcp` in a directory that shows no supported client, run without
  `--tool`, wrote the Claude Code project file `.mcp.json` and exited 0. It
  now asks which client to configure when standard input is a terminal.
  Without a terminal, or with `--ci`, it writes no file, lists the supported
  clients with the `--tool` value for each, and exits 1. A script that relied
  on the old default adds `--tool claude`, which writes the same file as
  before. A directory that shows a client (its config file, or a `.claude`,
  `.cursor` or `.vscode` directory) is configured as before.
- `detect` prints one more line under "No AI agents, MCP servers, or AI
  configs detected" and under "All detected AI tools have governance in
  place": `Looked for: <names>. Other assistants are not detected.` The names
  are the assistants, frameworks and local runtimes in the command's process
  and config lists.
- `detect --json` carries the same names as `coverage.assistants`, in the
  single-project and the workspace document. No other field changes, and the
  exit codes of `detect` are the same.
