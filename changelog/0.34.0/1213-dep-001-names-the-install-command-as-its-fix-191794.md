---
type: fixed
issue: 1213
---
#### DEP-001 (Dependency Lock File) names the install command as its fix (#1213)

- A `package.json` with no lock file beside it was reported by
  `hackmyagent secure` as a MEDIUM with a file and no fix: the record in
  `--format json` had no `fix` field and the text block printed no `Fix:`
  line. The failed record now carries the command that writes the lock
  file: `npm install`, or `yarn install` or `pnpm install` when the
  `packageManager` field of the `package.json` names yarn or pnpm. The text
  block prints it as `Fix: npm install`. `--fix` does not run the command,
  and the record stays `"fixable": false`. Its severity, file and message
  are unchanged.
- `hackmyagent explain DEP-001` printed `No fix is recorded for this check`.
  It now prints a `Fix:` line that names the three install commands and the
  lock file each one writes.
- `secure -b oasb-1 --verbose` prints `Fix: npm install` under a control
  whose only failing record is DEP-001 (6.1 to 6.4), where it printed the
  control's catalogue remediation, and the control's `remediation` in
  `--format json` holds the same command. After `secure --fix`, the count in
  `N remaining issues have fix guidance` includes the DEP-001 record.
