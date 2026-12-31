---
type: fixed
---
#### The main help no longer calls `attack --local` a red-team, and names static and semantic checks apart

- **`attack --local`.** `hackmyagent --help` listed it as "Red-team with N payloads", while
  `attack --help` says `--local` does not test an agent. The main help now says what
  `--local` does, in the attack command's words: it generates and parses payloads against a
  simulated response and tests no agent. A new example line runs the attack against an
  endpoint: `hackmyagent attack https://api.example.com`. The next-step line printed after a
  clean local `check` was labelled "Red-team test". It is now "Attack payloads" and says the
  same. In `attack --help` the target argument reads "API endpoint to attack", and
  `--system-prompt` no longer says "for local testing".
- **Check counts.** Help and summary lines printed one total as "N checks". They now name
  the static and the semantic checks apart, from the counts `check-metadata` reports as
  `staticChecks` and `semanticChecks`: the main help (description, `secure` example, quick
  start), `check --help` and `secure --help`. `secure --help` reads "Performs N static
  checks across M categories and K semantic checks", and its "And N more categories" tail
  counts the static categories. Two lines have room for one number and name the static
  checks: the tool list `init-mcp` prints, and the scan tool's description in the MCP
  server. The `explain` next step reads "All check IDs", with no number.
- `check-metadata --json` is unchanged and still reports `totalChecks`. No check, finding,
  severity, exit code, payload or `--json` output changes.
- Tests: `__tests__/cli/help-claims.test.ts` reads the help of every registered command and
  every line the source can print. It fails on a line that calls `--local` a red-team or a
  test, and on a line that prints the total as "N checks". On the previous main help it
  fails. `__tests__/cli/secure-help-check-count-derived.test.ts` and
  `__tests__/hardening/check-count-consistency.test.ts` follow the new sentences.
