---
type: fixed
---
#### A `contribute` or `telemetry` value that is not an object no longer stops the scan count or a saved choice

- With a string, a number, `true` or an array under `contribute` or
  `telemetry` in `~/.opena2a/config.json`, saving the contribution choice or
  counting a scan could throw, or write a file that did not hold the new
  value. A scan run with `--contribute` then ended normally without sharing
  its results. Such a value now reads as empty: it is replaced with an object
  when that section is written, and every other key in the file is kept.
