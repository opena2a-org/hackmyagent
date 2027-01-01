---
type: fixed
---
#### `check --json` writes a document when the target could not be fetched

- `check <target> --json` printed nothing on standard output when an npm
  download failed for a reason other than a missing package, when a GitHub
  clone timed out or failed another way, and when PyPI answered with a status
  other than 404; the error went to standard error alone, so a program that
  parses the output failed on empty text. Each of these runs now writes one
  document with `hackmyagentVersion`, `target`, `type`, `name`, `ecosystem`,
  `error` and `coverage`, where `coverage.measured` is `false` and
  `coverage.reason` is `target-unreachable`. `error` names the cause in plain
  words, such as `the registry could not be reached`, and holds no local
  path. The document of a PyPI request that fails before an answer gains
  `name`, `ecosystem` and `error`. The exit code stays 2 and standard error is
  unchanged.
- The document has no `found` member, because the run did not learn whether
  the target exists. Tell it from a missing target by `coverage.reason`:
  `target-not-found` for a target that does not exist, `target-unreachable`
  for one that could not be fetched.
- `check <npm package>` decides that npm does not have a package from npm's
  own error code. A package whose name holds `404` was reported as not found
  when the registry could not be reached; it is now reported as not fetched,
  with and without `--json`.
