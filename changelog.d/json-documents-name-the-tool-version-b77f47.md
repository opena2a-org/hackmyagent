---
type: changed
---
#### Three more JSON documents name the tool version, and the benchmark JSON carries each control's framework mappings

- `secure --json --output <file>`, `secure -b oasb-1 --format json` and
  `attack --format json` now open with `hackmyagentVersion`, the key every
  `--json` document on stdout already had. Before, a report written to a
  file, a benchmark report and an attack report did not say which version of
  the tool wrote them. Each of the three is the same bytes in a file as on
  stdout, so a benchmark or attack report written with `--output` now ends
  with a newline.
- Each control in `secure -b oasb-1 --format json` and in the `infraResult`
  of `secure -b oasb-2 --format json` has a new last key, `frameworkMappings`:
  the entries the OASB-1 catalogue lists for that control under
  `cisControls`, `nistCsf`, `owaspTop10`, `iso27001` and `soc2`. A framework
  the catalogue does not map the control to is absent. No other key moved,
  and the rating, the score and the SARIF, HTML and text reports are as they
  were.
