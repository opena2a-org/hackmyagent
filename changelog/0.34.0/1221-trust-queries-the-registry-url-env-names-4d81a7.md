---
type: fixed
---
- `hackmyagent trust` looks packages up in the registry that `REGISTRY_URL`
  names, as the other registry commands do. Its `--registry-url` default was
  the public registry whatever `REGISTRY_URL` held, so a single lookup,
  `--batch` and `--audit` queried `https://api.oa2a.org` on a machine set up
  for another registry. An explicit `--registry-url` still takes precedence,
  and a `REGISTRY_URL` that is not https or plain http to this machine is
  still refused before any lookup.
