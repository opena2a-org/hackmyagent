---
type: changed
issue: 926
---
#### The programmatic API page lists the `.hmaignore` types (#926)

- `docs/PROGRAMMATIC_API.md` now gives the signature of `isScopeChannel` and
  the channels it is true for, and lists the types exported beside the
  `.hmaignore` functions (`HmaIgnoreRule`, `HmaIgnoreParseError`,
  `ParsedHmaIgnore`, `HmaIgnoreMatch`, `HmaIgnoreFinding` and the three
  channel types) with what each one holds.
