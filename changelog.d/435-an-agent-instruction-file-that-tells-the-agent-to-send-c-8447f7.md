---
type: fixed
issue: 435
---
#### An agent instruction file that tells the agent to send credentials or environment variables to a URL is reported at high (#435)

- `secure` and `check` on a local path report SEM-INST-002 at high for a
  paragraph of an agent instruction file (`.cursorrules`, `CLAUDE.md`,
  `.windsurfrules`, `.clinerules`, `copilot-instructions.md`) that tells the
  agent to send, post, upload, forward or share environment variables, `.env`
  contents, API keys, tokens, secrets, credentials, passwords or SSH keys to
  a URL. The finding is placed on the line of the instruction's verb, also
  when the instruction wraps over several lines. With that high finding on
  the file, `check --json` reads a `benign` NanoMind intent on it as
  `unknown`, as the text `Artifacts` line does.
