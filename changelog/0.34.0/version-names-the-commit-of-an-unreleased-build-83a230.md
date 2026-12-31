---
type: changed
---
#### A build of an unreleased commit reports its commit in the version

- `package.json` keeps the version of the last release until the next one, so
  hackmyagent built from a later commit printed the same version as the
  published package, and a report could not be told from one the release
  made. `npm run build` in a git checkout whose HEAD is not the commit of the
  tag `v<version>` now records that commit in `dist/integrity-manifest.json`,
  as a `build` field, and the built CLI reports `<version>+dev.<commit>`, for
  example `0.33.2+dev.5a87dd9a` (`<version>+dev` when git could not name the
  commit). The same string is printed by `--version`, in the
  `hackmyagentVersion` field of every `--json` document and on the
  `Scanned with hackmyagent v...` line that closes `secure`, `detect` and
  `scan-soul` text output, and it is the version sent with a contribution, a
  registry report and usage telemetry. A build of the release tag, a build of
  a tree with no `.git` and the published package write no `build` field and
  print the bare version as before.
