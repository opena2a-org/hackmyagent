---
type: changed
issue: 505
---
#### More reports name the version that wrote them, and help states a default once (#505)

- The closing `Scanned with hackmyagent v<version>` line of `secure`,
  `detect` and `scan-soul` text output is now also printed by `check`,
  `fix-all`, `attack`, `red-team`, `scan`, `scan-text` and `wild`. `trust`,
  `explain`, `rollback` and `harden-soul` close with `hackmyagent v<version>`.
  As before, the line is printed only after a run that wrote a report to
  standard output, and never with `--ci`, in `--json` or in another machine
  format. `secure --ci` therefore stays without it. The text output of
  every other command, such as `backups`, `eval oracle` and `create-skill`,
  is unchanged and carries no version line.
- `detect --json`, `attack --json`, `wild --json`, `secure -b oasb-1 --format
  json` and `secure -b oasb-2 --format json` carry the version as
  `hackmyagentVersion`, the first key of the document, as `secure --json` and
  `check --json` already did. So does the JSON file that `-o` writes for
  `attack`, `wild` and `secure -b`. In the `oasb-1` document the `version` key
  is still the version of the benchmark. `eval oracle --format json` is
  unchanged and does not carry the key.
- `detect --export-csv` carries the version in a new last column, `Tool
  Version`, on every row; the ten earlier columns keep their order and
  position.
- `--help` printed some defaults twice, for example `Agent directory to scan
  (default: current directory) (default: "")` under `fix-all`. An argument or
  option whose description states its default now prints it once, in the
  description's words. This changes twelve help entries across `secure`,
  `scan-soul`, `fix-all`, `rollback`, `harden-soul`, `init-mcp`, `attack` and
  `trust` and the hidden `secure-openclaw` and `secure-nemoclaw`. The
  `--registry-url` entry reads `(default: the REGISTRY_URL environment
  variable, else https://api.oa2a.org)`.
- `explain` names the credential command as `secure` does on the same
  finding: `explain CRED-001` printed `Run: opena2a protect .` and now prints
  `Run: npx opena2a-cli protect .` on an install without the `opena2a`
  command.
- `red-team --help` and the root `--help` no longer cite
  `docs/design/redteam-nanomind-judge.md`, a file the npm package does not
  hold.
- `secure --ci` prints one line for each AI runtime installed outside the scan
  target, in place of the Machine Posture section. The line names the
  runtime and its directory, carries the section's sentence on scope word for
  word, and ends with the command that scans the runtime. Every runtime the
  section listed is still listed. The section without `--ci`, the
  `machinePosture` field of `--json`, the findings, the score and the exit
  code are unchanged.
