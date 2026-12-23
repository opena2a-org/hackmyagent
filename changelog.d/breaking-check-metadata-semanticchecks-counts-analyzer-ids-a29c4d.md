---
type: fixed
breaking: true
---
#### Breaking: `check-metadata` reports `semanticChecks` as the check ids the analyzers emit

- `check-metadata --json` reported `semanticChecks: 45`, every `AST-` and `SEM-` id in the
  check inventory, while the README gave 29 NanoMind semantic checks, the distinct check ids
  the seven analyzers emit. The two figures are one now: `semanticChecks` is 29, the 26 `AST-`
  ids and `UNICODE-STEGO-001`, `-004` and `-005`, which the stego analyzer emits.
- Those three `UNICODE-STEGO` ids are counted once, as semantic, so `staticChecks` and the
  `static declared` figure on the scan `Checks` line go from 258 to 255. The static scanner
  reports them as before; only the count they are listed under changes.
- The 19 `SEM-` ids of the structural layer are a new field, `structuralChecks: 19`.
  `staticChecks + semanticChecks + structuralChecks` equals `totalChecks`, which stays 303
  across 81 categories, and no id is counted in two of them. `checks` lists the same ids.
- A script that reads `semanticChecks` or `staticChecks` as the old figures needs the new
  ones. README, `docs/SECURITY_CHECKS.md` and the sample outputs in `docs/` state 255.
  Tests: `__tests__/hardening/check-count-consistency.test.ts` holds `semanticChecks` to the
  analyzers' `checkId` literals, id for id, and `__tests__/hardening/checkid-census.test.ts`
  reads the three counts from the command's output.
