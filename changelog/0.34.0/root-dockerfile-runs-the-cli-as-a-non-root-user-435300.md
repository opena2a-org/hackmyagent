---
type: added
issue: 1003
---
#### A `Dockerfile` at the repository root runs the CLI as a non-root user (#1003)

- The repository now has a `Dockerfile` at its root. It builds `dist` from `src` and runs the
  CLI as the unprivileged `node` user, so a scan can run isolated from the rest of the
  machine, reading only the directory mounted at `/scan`. `CONTRIBUTING.md` gives the build and
  run commands. The npm package is unchanged and stays the supported install.
- `secure --ci .` on this repository now passes SANDBOX-001 Container Isolation on that file,
  and SANDBOX-002 and PROC-001 pass on its `USER node` line.
