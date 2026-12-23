---
type: fixed
issue: 959
---
#### The default `secure` output for UNICODE-STEGO-001 prints the finding's "Found ..." message clause (#959)

- The finding's message, such as "Found zero-width characters (U+200B-200D)
  in lib/a.js", appeared only in `--json`. The text output printed the same
  types in a sentence of its own, "This file contains zero-width characters
  (U+200B-200D)". The line under the finding's location now opens with the
  message's own clause, "Found zero-width characters (U+200B-200D).", followed
  by the guidance as before; the path is on the location line above it. A file
  that holds more than one type prints them joined as the message joins them,
  for example "Found zero-width characters (U+200B-200D) and bidi overrides
  (U+202A-202E, U+2066-2069).".
- The `guidance` field of the finding in `--json` opens with the same clause.
  Which files the check reports, and at which severity, is unchanged.
