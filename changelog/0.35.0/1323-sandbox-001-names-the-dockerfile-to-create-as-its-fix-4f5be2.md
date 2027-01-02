---
type: fixed
issue: 1323
---
#### SANDBOX-001 (Container Isolation) names the Dockerfile to create as its fix (#1323)

- A project with no container file was reported by `hackmyagent secure` with
  a file and a `Verify:` line and no fix. The failed record now carries one:
  create a Dockerfile that runs the agent as a non-root user, and mount only
  the paths the agent needs, read-only where it does not write to them. The
  text block prints it as a `Fix:` line, and the record in `--format json`
  has it in `fix`. `--fix` does not write the file, and the record stays
  `"fixable": false`. Its severity, file and message are unchanged.
- `hackmyagent explain SANDBOX-001` printed `No fix is recorded for this
  check`. It now prints the same `Fix:` line.
- `secure -b oasb-1 --verbose` prints this fix under control 9.4 when
  SANDBOX-001 fails, where it printed the control's catalogue remediation,
  and the control's `remediation` in `--format json` holds the same text.
  After `secure --fix`, the count in `N remaining issues have fix guidance`
  includes a reported SANDBOX-001 record.
