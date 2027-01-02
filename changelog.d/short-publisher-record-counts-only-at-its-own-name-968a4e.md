---
type: fixed
---
#### `check` counts a `publisher=` record only under `_hackmyagent`

- `check` verifies a publisher from the short TXT record
  `publisher=<name>` only when the record is read at the `_hackmyagent`
  name of a domain, as `docs/dns-verification.md` says. Before, the same
  record in the root domain also marked the publisher as verified; now it
  leaves the publisher unverified.
- `hackmyagent-verify=`, `hackmyagent-publisher=` and `opena2a-verify=`
  count at the root domain and under `_hackmyagent`, as before. The names
  asked and the result of a verified publisher are unchanged.
- To keep a publisher verified with the short form, put the record at
  `_hackmyagent.<domain>`, or use one of the three longer forms in the
  root domain.
