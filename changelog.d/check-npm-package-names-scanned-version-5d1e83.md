---
type: changed
---
#### `check <npm-package>` names the version it scanned

- `hackmyagent check express` now prints the version of the tarball it downloaded in the report header (for example `v4.21.2 · library`), and `--json` carries it as `version`, as the PyPI arm already did. The version is read from the unpacked `package.json`; a manifest without a string version leaves the header as before, and control characters in it are shown escaped.
