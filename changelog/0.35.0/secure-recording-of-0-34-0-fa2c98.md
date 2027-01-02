---
type: changed
---
#### The `secure` recording is rendered from the published 0.34.0

- `docs/vhs/secure.gif`, its two frames and its text version,
  `docs/vhs/secure-capture.txt`, are rendered from the published 0.34.0, and
  `docs/vhs/secure.json` names that build by its version and npm integrity.
  They showed the 0.33.2 report before.
- `docs/vhs/docker/Dockerfile` takes the `v0.12.0` image of VHS as its base,
  pinned by its digest. It took `ghcr.io/charmbracelet/vhs:latest`. That tag
  moved to an image with no ttyd, and a render stopped with
  `ttyd is not installed`.
- `docs/vhs/secure.tape` scrolls back 400 lines before the first screen it
  holds. It scrolled back 100, and the 0.34.0 report is longer than that
  reaches, so the first screen no longer began at the typed command.
