---
type: fixed
breaking: true
---
#### Breaking: `check --no-scan` names a rate-limited Registry answer `rate-limited`

- When the OpenA2A Registry answered HTTP 429, `check <name> --no-scan --json`
  wrote `errorClass: "registry-unreachable"`, the class of a timeout or a
  server error. It now writes `errorClass: "rate-limited"`, and stderr says
  that the Registry is limiting requests, that nothing was verified, and to
  run the same command again later. This holds for npm, PyPI and GitHub names.
- Every other JSON field and the exit code (2) are unchanged, and every other
  failed query is still `registry-unreachable`. A script that matches
  `registry-unreachable` to retry a 429 now also needs to match
  `rate-limited`.
