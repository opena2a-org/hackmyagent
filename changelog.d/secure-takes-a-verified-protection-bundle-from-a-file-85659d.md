---
type: added
---
#### `secure --protection-bundle <file>` matches the signatures of a verified local bundle

- `hackmyagent secure` takes the path of a signature bundle built by the
  aiis-signatures repository, from `--protection-bundle <file>` or
  `HMA_PROTECTION_BUNDLE`, with its manifest beside it. The pair is verified
  before any signature is used: sizes and SHA-256 digests of the bundle and of
  each signature, the schema version, the retired id list, and the manifest's
  own layout. Each injection signature is then matched against the text files
  of the tree. A match is a finding at the signature's severity that carries
  the signature id and the bundle version in the text, `json`, `sarif`, `html`
  and `asff` reports, and one line names the bundle version the run used.
- A bundle that does not verify is refused whole. The run prints one line that
  starts `Protection bundle refused:` and gives the reason, reports what it
  reports with no bundle, and keeps the exit code it has with no bundle.
- Nothing is fetched and nothing is sent, and no bundle is shipped in the
  package. Without the option every report is the one it was before. The
  page: `docs/protection-bundle.md`.
