---
type: changed
---
#### `secure --json --output` names the tool version in the file, and the benchmark JSON carries each control's framework mappings

- The file `secure --json --output <file>` writes now opens with
  `hackmyagentVersion`, the version of the tool that wrote it. Before, only
  the same document on stdout carried that key.
- The file `--output` writes for `secure -b oasb-1 --format json` and for
  `attack --format json` now ends with a newline, as the document on stdout
  does. Both documents already opened with `hackmyagentVersion`, on stdout
  and in a file, and still do.
- Each control in `secure -b oasb-1 --format json` and in the `infraResult`
  of `secure -b oasb-2 --format json` has a new last key, `frameworkMappings`:
  the entries the OASB-1 catalogue lists for that control under
  `cisControls`, `nistCsf`, `owaspTop10`, `iso27001` and `soc2`. A framework
  the catalogue does not map the control to is absent. No other key moved,
  and the rating, the score and the SARIF, HTML and text reports are as they
  were.
