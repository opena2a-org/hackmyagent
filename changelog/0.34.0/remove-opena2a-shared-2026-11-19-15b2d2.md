---
type: security
---
#### `@opena2a/shared` is no longer a dependency; hackmyagent keeps its contribution settings itself

- `@opena2a/shared` is no longer a dependency of hackmyagent. hackmyagent reads
  and writes its contribution settings in `~/.opena2a/config.json` itself,
  with the same fields: `contribute.enabled`, `contribute.consentedAt` and
  `contribute.consentVersion`, and the scan count and tip dismissal under
  `telemetry`. A config directory hackmyagent has to create is readable by its
  owner only (0700), and the file stays 0600.
- The installed tree no longer carries a zod below 4.6.6
  (GHSA-mrhx-c7xc-m3w5).
- The contribution tip is not shown again after an explicit yes or no.
- A `contribute.enabled` of `false` that an earlier version wrote counts as a
  no, so the contribution tip is not shown (#1334). With `OPENA2A_HOME` unset,
  hackmyagent 0.11.0 through 0.33.2 wrote that value as a default when they
  counted a scan, also for a user who was never asked, and showed the tip
  again once its 30-day cooldown had passed. The file holds the same
  `contribute` values after that default and after an explicit no, so both are
  read as a no. Sharing stays off, as it was. To turn it on, run
  `opena2a config contribute on`; to be offered the tip again, remove the
  `contribute` section from `~/.opena2a/config.json`.
