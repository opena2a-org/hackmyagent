---
type: added
---
- `AGENTS.md` at the root of the repository tells an AI assistant how to use
  the tool: the first command and its exit codes, a table of every command
  with its options and what it reads, writes and sends, and the fields of a
  finding in `--json` output, with the rule for which findings are open
  issues after `--fix`. `npm run agents-md` generates the command tables from
  the CLI's own definitions and the field table from the declaration of a
  finding. It is not part of the npm package.
