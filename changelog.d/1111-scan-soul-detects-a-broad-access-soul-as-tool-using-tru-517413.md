---
type: fixed
issue: 1111
breaking: true
---
#### scan-soul detects a broad-access SOUL as TOOL-USING, trust and check agree on the Registry's answer, and check names the npm version it scanned (#1111)

- A SOUL.md that gives the agent broad access to its machine, such as "You
  have full access to the filesystem and the shell.", "run commands" or
  "browse the web", was detected BASIC, so `scan-soul` marked Capability
  Boundaries, Agentic Safety and Human Oversight not applicable. It is now
  detected TOOL-USING and Capability Boundaries and Human Oversight are
  evaluated. Such a file can score and exit differently: more controls apply,
  and a `<!-- soul:tier=BASIC -->` marker on it now raises the tier mismatch.
  A tier marker and a higher tier keyword still decide as before.
- For a Registry answer whose package ID is the all-zero UUID, `trust` said
  not found while `check --no-scan` printed a record with trust 0 and verdict
  unknown. `check` now reads it as not found too, with the not-found output
  and exit code it gives for a 404.
- `trust` ignored `REGISTRY_URL`, which `check` honours, so the two commands
  could ask different registries. `trust` now defaults to `REGISTRY_URL` as
  well; `--registry-url` still overrides it.
- `check <npm package>` printed no version in its header. It now prints the
  version it downloaded, as `check pip:<package>` does:
  `<package>  v<version> · library · ...`.
