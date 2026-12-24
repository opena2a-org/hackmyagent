---
type: fixed
breaking: true
---
#### Breaking: `secure` reports IO-004 (path traversal) with the file and line it matched

- IO-004 fails when a `.ts` or `.js` file holds `req.params` and `readFile`
  with no `path.normalize` or `path.resolve`. Its failing record named no
  file, and `secure` leaves a failed finding with no file out of the report
  and the score, so the match was never shown. The finding now carries
  `file`, the first matching file relative to the scanned directory, and
  `line`, the line of the first `readFile` in that file. It is listed in the
  report and counted in the score, at high as before, on the project types
  IO-004 applies to (API servers and web apps).
- **Breaking:** a `secure` run over such a tree now lists one more high
  finding and scores lower, so an invocation that exited 0 can exit 1.
- `details.files` lists every matching file and `details.lines` gives the
  line of the first `readFile` in each. A path rule in `.hmaignore` or
  `ignorePaths` that names some of those files leaves the finding in place
  for the others, with `file` and `line` moved to the first file still in
  scope. When the rules name every matching file, the result lists the
  finding under `outOfScope` with the channel that set it aside, as it does
  for any other finding.
- Under `--nanomind` the analyst reads what it read before. The file IO-004
  names stays in the coverage sweep, on every project type and whether or
  not IO-004 is set aside with `--ignore` or `.hmaignore`, and IO-004 takes
  none of the ten places of the per-finding stage.
- What makes IO-004 fail is unchanged, and a passing IO-004 carries no file,
  line or details, as before.
