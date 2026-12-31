---
type: fixed
issue: 956
---
#### check of a GitHub repository or a PyPI package suggests a `check` command that check accepts for the same target (#956)

- After `check` of a GitHub repository whose name holds a dot, the
  `AI analysis:` line in Next Steps named it `<org>/<repo>`, as in
  `hackmyagent check <org>/next.js --nanomind`. `check` refuses that with
  `Invalid skill identifier: unrecognized format.` and exits 1. The line now
  names `https://github.com/<org>/<repo>`. A repository whose `<org>/<repo>`
  `check` reads as GitHub is named as before.
- After `check pip:<name>` or `check pypi:<name>`, the line named the package
  without its prefix, as in `hackmyagent check <name> --nanomind`. `check`
  looks such a name up on npm, where it belongs to another package, and
  refuses it when it holds a dot. The line now names the package as it was
  typed, as in `hackmyagent check pip:<name> --nanomind`.
- The `Fresh scan` line that `check --no-scan` prints for a Registry record
  of a GitHub repository or a PyPI package names the same targets.
