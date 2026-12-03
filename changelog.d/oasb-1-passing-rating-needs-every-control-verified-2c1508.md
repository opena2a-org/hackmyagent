---
type: fixed
breaking: true
---
#### `secure -b oasb-1` awards Certified, Compliant or Passing only when every control in scope is verified

- The compliance figure is passed / (passed + failed), so an unverified
  control is outside it, and the rating read that figure alone. A tree with
  34 controls unverified at `-l L3` read `Passing (L3 not assessed)` at 92%
  and exited 0, and a tree with one `.gitignore` read `Certified` at
  `-l L1 --scan-depth quick`.
- Certified, Compliant and Passing now need every control at the assessed
  level, and the levels below it, verified. When the ladder would award one
  of them with a control unverified, the rating is `Incomplete`: the text
  report says so under `Unverified:`, and the run exits 1 where it exited 0.
  `--format json`, `asp`, `html` and the MCP `hackmyagent_benchmark` tool
  carry the same rating. The compliance figure is computed as before.
