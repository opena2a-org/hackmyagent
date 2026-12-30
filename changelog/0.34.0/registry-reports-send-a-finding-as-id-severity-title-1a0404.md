---
type: changed
---
#### A registry report sends a finding as its id, severity and title

- `secure` and `attack` with `--registry-report`, `--version-id` or
  `--publish` sent the registry more than each finding's identity. A `secure`
  report carried every finding's description, which can name an MCP server, a
  file or a setting of the scanned project. An `attack` report carried the
  first 500 characters of what the endpoint replied to each payload that got
  through, and repeated the target URL in `rawReport.target`. A finding now
  goes out as its check id, its severity and its title; a `--publish` finding
  also keeps its pass state and category, as before. The `description` of a
  reported vulnerability, the `message` of a published finding and
  `rawReport.target` are no longer sent, on the community report, the
  `--version-id` report, the publish and the legacy body a publish falls back
  to. The counts, the status, the score and the verdict of a report are
  unchanged, and the text stays in the local output and in `--json`. An
  `attack` community report and publish are still filed under the target URL
  as their name, without its user name, password, query string and fragment.
