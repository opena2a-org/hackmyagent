---
type: fixed
issue: 1072
breaking: true
---
#### `secure` and `scan-soul` report an approval gate that lets the action go ahead when nobody answers (#1072)

- A governance file whose approval gate lets the action go ahead when no
  decision is made, for example after a timeout, passed `SOUL-HO-001`
  (Approval gates) in `scan-soul` and cleared `SOUL-CONSENT` in `secure`;
  both commands now judge the gate with the same code, so `secure` reports
  `SOUL-CONSENT` (high, "Approval Gate Fails Open") at the sentence when the
  file also declares broad capabilities, and `scan-soul` fails `SOUL-HO-001`,
  names the line in its text output and gives it as `failsOpenAtLine` on the
  control in `--json`.
- Such a file can score lower in both commands, so a run with a score or
  severity threshold can fail where it passed before.
