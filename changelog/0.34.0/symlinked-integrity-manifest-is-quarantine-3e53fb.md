---
type: security
breaking: true
---
#### An installed package whose integrity manifest is a symlink fails the startup check with exit 3

- The startup integrity check refused a symlink in place of
  `dist/integrity-manifest.json` and wrote `INTEGRITY MANIFEST REJECTED` to
  stderr, but the command then ran as if the check had passed. In an
  installed package, every command now prints `INTEGRITY CHECK FAILED` with
  the path of the symlink and exits 3, as it does for a changed `dist/` file.
  Reinstalling the package restores the manifest.
- A source checkout and a package with no manifest behave as before.
