---
type: fixed
issue: 426
breaking: true
---
#### Breaking: `secure` reports IO-004 (path traversal) with the file and line it matched (#426)

- When a `.ts` or `.js` file passed `req.params` to `readFile` with no
  `path.normalize` or `path.resolve`, IO-004 failed without a file, and
  `secure` left it out of the report and the score. It is now a high finding
  that names the first matching file and the line of its first `readFile`, and
  lists every matching file in `details.files`. An API or web project with such
  a file can score lower than before, and `secure` exits 1 on it where it could
  exit 0.
- Your own path rules now apply to IO-004: an `.hmaignore` `<path>` rule, an
  `.hmaignore` `<path>:IO-004` rule, and the `ignorePaths` scan option. Each
  file one of them covers is counted in the IO-004 row of `outOfScope`, and the
  row says which kind of rule covered it. IO-004 still fails on any matching
  file they do not cover. When they cover every matching file, OASB-1 control
  3.4 is reported as suppressed and unscored, where it was failed before.
- An `outOfScope` row for a finding covered by the `ignorePaths` scan option
  now has `suppressedBy: "ignorePaths"`. It said `hmaignore-path` before, for
  every check, even with no `.hmaignore` in the project.
