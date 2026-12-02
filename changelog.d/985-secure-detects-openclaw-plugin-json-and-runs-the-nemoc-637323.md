---
type: added
issue: 985
---
#### `secure` detects `openclaw.plugin.json` and runs the NemoClaw checks when a NemoClaw install is present (#985)

- `openclaw.plugin.json` and a `.nemoclaw/` directory now put a target on the
  `openclaw` platform, beside `.openclaw/`, `.moltbot/` and `openclaw.json`.
- They also make a target an OpenClaw project, so its gateway (`GATEWAY-`)
  and CVE (`CVE-`) findings count, in a project whose package is not a web
  app, an API or an MCP server. Those three keep their own type and every
  check it runs.
- When the target holds `.nemoclaw/`, or the home directory holds
  `~/.nemoclaw`, `secure` runs the NemoClaw runtime checks (`HMA-NMC-001` to
  `HMA-NMC-052`) on that directory and on this machine: Docker containers,
  listening ports, processes and shell history. They print in a `NemoClaw
  checks (HMA-NMC)` section and in the `nemoClaw` field of `--json`, are not
  included in the score, the findings or the exit code, and are skipped with
  `--no-machine-posture`. A `~/.nemoclaw` install was previously only listed
  under Machine Posture.
- The 28 HMA-NMC checks are counted: 334 checks across 83 categories, 289 of
  them static. `explain` and `check-metadata` describe each one.
