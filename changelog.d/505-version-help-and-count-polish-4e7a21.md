---
type: fixed
issue: 505
---
#### `detect --json` and benchmark JSON carry the version, help drops repeated defaults, fix-all counts findings (#505)

- `detect --json`, `secure -b oasb-1 --format json` and
  `secure -b oasb-2 --format json` now carry the top-level
  `hackmyagentVersion` field, as the other `--json` documents already did.
  With `detect --json` over a workspace, the field is on the document, not on
  each `projects` entry.
- `fix-all --dry-run --json` reported `totalFixed` as the number of previewed
  fixes, although the run wrote nothing. It is now 0 under `--dry-run`. In
  every mode `totalFixed`, and the `N fixed` / `N fixable` count of the text
  summary, count findings rather than fix records, so
  `totalFindings - totalFixed` equals `remainingIssues`.
- `--help` no longer prints the default twice: `fix-all`'s `directory`
  argument lost its `(default: "")`, and `--registry-url` of `secure`,
  `attack` and `scan-soul` says that `REGISTRY_URL` sets the default beside
  the default itself.
- `red-team --help` named a design note by a repository path that the
  installed package does not contain. It now gives the note's URL.
