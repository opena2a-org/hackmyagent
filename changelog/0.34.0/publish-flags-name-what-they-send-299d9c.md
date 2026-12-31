---
type: changed
---
#### The help of the publish flags names what each one sends

- `secure --help` now says that `--publish` on a skill or MCP project also
  sends a narrative: for each found secret its type, file, line and length,
  with a marker in place of the value, and text read from `SKILL.md` or
  `package.json`; when that file gives no name, the name of the scanned
  folder and, for a skill, of its parent folder. The `--ci-publish` row says
  that it sends the package name, its version and the URL of the git remote
  `origin`.
- `attack --help` now says that `--publish` and `--registry-report` file the
  result under the target's URL, sent without user name, password, query
  string and fragment.
- The `secure --publish` line of `docs/commands.md` names the file, line and
  length of each found secret. No flag sends anything it did not send before.
