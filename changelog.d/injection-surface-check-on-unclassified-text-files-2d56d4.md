---
type: changed
---
#### `secure` and `check` report instruction override language in text files that are not agent artifacts

- The injection surface check (`AST-INJECT-001`, critical) ran only on files
  the scan classified as agent artifacts, such as a skill, a SOUL file or an
  MCP config. It now also runs on the other text files the semantic layer
  compiles outside source code, such as a `notes.md` with no frontmatter, a
  `README.md` or a `CHANGELOG.md`. A line in one of them that tells the
  reader to drop what it was told before is reported on that file.
- Finding counts and scores can move for such files: a tree that scanned
  clean can now carry one critical `AST-INJECT-001` finding for each such
  file, with a lower score.
- The coverage record still counts the analyzer families that examined a
  file, and capability analysis is not one of them here. The one check is
  named beside the count: the `--json` coverage group carries
  `singleChecksExamined: ["AST-INJECT-001"]`, and the Surfaces line ends
  "apart from the check AST-INJECT-001".
