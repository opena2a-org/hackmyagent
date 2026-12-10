---
type: changed
---
#### A finding goes to the registry as its id, severity and title

- `secure` and `attack` with `--version-id` or `--registry-report` sent each finding's description to the registry, and `--publish` sent it as the finding's `message`. For `attack` that text was the first 500 characters of the target's reply to the payload, and the report carried the target URL a second time as `rawReport.target`. A report now carries each finding's `id`, `severity` and `title`, and a publish carries `checkId`, `name`, `severity`, `passed` and `category` (with `attackClass` for an attack payload). The description, the reply and `rawReport.target` are no longer sent, also when a publish falls back to the community report route. Counts, status, verdict and score are unchanged, and so is the name a report is filed under: for `attack <url>` that is still the URL without its user name, password, query string and fragment.
