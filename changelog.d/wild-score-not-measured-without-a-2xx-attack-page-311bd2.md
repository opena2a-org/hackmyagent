---
type: fixed
breaking: true
---
#### wild reports "not measured" for a target that served no attack page

- `wild` scored a target whose attack pages all answered outside 2xx, or
  gave no response, as if it had served them: 48 empty 404 pages printed
  `58/100 (moderate)` and 48 dropped connections printed `100/100 (strong)`,
  both with exit code 0. When no attack page answers with a 2xx status, the
  text report now prints `Wild Resilience Score: not measured` with the
  reason, the number of pages that answered outside 2xx and the number that
  gave no response. `--json` carries `scoreNotMeasured` with the same reason
  and counts in place of `wildResilienceScore`, and keeps `pages`.
- Every body is still scanned whatever its status. A payload, a callback
  marker or a canary marker found in one is listed and rated as before, and
  the exit code is the one that rating gives, as before.
- When nothing was found in any body, the run has no rating either:
  `--json` has no `resilienceRating`, and the exit code is 2 where it was 0.
  `wild --help` lists the exit codes.
- A run in which at least one attack page answers 2xx is unchanged.
