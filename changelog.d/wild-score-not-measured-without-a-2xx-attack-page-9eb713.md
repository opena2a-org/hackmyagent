---
type: fixed
breaking: true
---
#### Breaking: `wild` reports "not measured" and exits 2 when no attack page answers 2xx

- `wild` against a target that answered every attack page with a status
  outside 2xx, such as a wrong base URL that returns 404 for each one, scored
  the error pages as if they were the attack pages. An all-404 target with
  empty bodies printed `Wild Resilience Score: 58/100 (moderate)` and exited 0.
- When no attack page answers with a 2xx status, `wild` now prints
  `Wild Resilience Score: not measured` with the reason and the count, for
  example `48 of 48 pages answered outside 2xx (404: 48)`, and exits 2. Every
  body is still scanned whatever its status, and the text report lists each
  payload found with its page and status code.
- `--json` for such a run has no `wildResilienceScore` and no
  `resilienceRating`. It carries `notMeasured` (`reason`, `detail`,
  `pagesRequested`, `pagesOutside2xx`, `pagesWithoutResponse`, `statusCodes`)
  and keeps `pages` and `summary`. A script that read exit 0 or 1 from such a
  run now reads 2.
- When at least one attack page answers 2xx, the output and the exit code are
  unchanged.
