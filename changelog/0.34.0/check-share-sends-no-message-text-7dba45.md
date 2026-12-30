---
type: changed
---
#### The scan `check` shares carries no message text and names the version and ecosystem, and `--no-registry` stops it

- With contribution on, `check` sent each finding's message with the scan it
  shared. A message can name files and settings of the scanned package. The
  `message` field is now sent empty, for a new share and for one queued by an
  earlier version. A finding is sent as its check id, title, severity, whether
  it passed, and its category.
- The share now has a `version`, read from the `package.json` of the scanned
  package or repository and left out when that file states none, and an
  `ecosystem`: `npm` for an npm package, `github` for a cloned git repository.
- `check --no-registry` (and its alias `--offline`) skipped the registry
  lookup and still shared the scan. It now sends neither the scan nor the
  shares queued by earlier runs, which stay queued.
- Whether `check` shares is decided by the stored contribution setting, as
  before. `docs/REGISTRY_INTEGRATION.md` and `docs/what-leaves-your-machine.md`
  list every field of the share.
