---
type: fixed
issue: 1225
breaking: true
---
#### `DEP-001` holds each `package.json` in the tree to a lock file, and names the one that has none (#1225)

- `secure` looked for a lock file only beside the `package.json` at the root of
  the scanned directory. Its finding (`Dependency Lock File`, MEDIUM) named
  `package-lock.json` with no directory and gave no fix. It now reads every
  `package.json` in the tree outside `node_modules` and reports one finding for
  each that has no `package-lock.json`, `yarn.lock` or `pnpm-lock.yaml`. The
  finding's `file` is that `package.json`, and its `Fix:` line gives an
  `npm install --package-lock-only` command for that directory, which writes
  the lock file and runs no package script.
- A workspace member needs no lock file of its own when its workspace root's
  lock file covers it: npm and pnpm lock files list their members, and for
  `yarn.lock` the root's `workspaces` patterns name them. The passing record in
  `--json` names each such member and the lock file.
- A tree with a `package.json` below its root that has no lock file now reports
  findings it did not report before, so its score, and the exit code of
  `secure -b oasb-1` or of a run with `--fail-below`, can change. In an
  `.hmaignore`, a path rule that set this finding aside by naming
  `package-lock.json` now has to name the `package.json`.
