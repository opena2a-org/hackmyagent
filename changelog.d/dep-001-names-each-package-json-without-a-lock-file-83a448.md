---
type: fixed
issue: 1148
breaking: true
---
#### `DEP-001` names each `package.json` that has no lock file (#1148)

- `secure` reported `Dependency Lock File` (`DEP-001`, MEDIUM) at
  `package-lock.json`, a path that is not in the tree, and read only the
  `package.json` at the root of the target. A Go repository whose only
  manifests were `fixtures/a/package.json` and `fixtures/b/package.json` got
  no `DEP-001` finding for either.
- `DEP-001` now reads every `package.json` of the target, outside `.git` and
  `node_modules`, and reports one MEDIUM finding for each that has no
  `package-lock.json`, `yarn.lock` or `pnpm-lock.yaml` in its own directory.
  The finding is located at that `package.json` (`fixtures/a/package.json`),
  and its message names the lock files looked for. A package of a workspace
  whose lock file is at the workspace root is reported at its own
  `package.json`.
- In `--json`, the `file` of a failing `DEP-001` record is the path of the
  `package.json`, where it was `package-lock.json`, and its `message` is
  `No lock file beside this package.json (expected package-lock.json, yarn.lock or pnpm-lock.yaml) - dependency versions may vary between installs`.
  A target can carry more than one `DEP-001` finding, so its score and the
  exit code of a gated run can move on a tree with a `package.json` below the
  root. A `.hmaignore` path entry of `package-lock.json` no longer matches
  the finding; the entry that does is the path of the `package.json`.
- The `Verify:` line is unchanged for a manifest at the root, and for one
  below it tests the lock file beside that manifest:
  `test -e <target>/fixtures/a/package-lock.json || echo "package-lock.json absent"`.
- A tree where every `package.json` has a lock file beside it still records
  one passing `DEP-001`, and a tree with no `package.json` still records it
  not applicable.
